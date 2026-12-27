package db

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/blacktop/ipsw/internal/model"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"gorm.io/gorm/schema"
)

// Sqlite is a database that stores data in a sqlite database.
type Sqlite struct {
	URL string
	// Config
	BatchSize int

	db *gorm.DB
}

// NewSqlite creates a new Sqlite database.
func NewSqlite(path string, batchSize int) (Database, error) {
	if path == "" {
		return nil, fmt.Errorf("'path' is required")
	}
	return &Sqlite{
		URL:       path,
		BatchSize: batchSize,
	}, nil
}

// OpenSqliteForReading connects to the Sqlite database at path without migrating
// or compacting it, which would rewrite the whole file. Only a missing database,
// or one from an older version of the schema, is first brought up to date as
// [Sqlite.Connect] does.
func OpenSqliteForReading(path string) (Database, error) {
	if path == "" {
		return nil, fmt.Errorf("'path' is required")
	}
	s := &Sqlite{URL: path}
	if err := s.open(); err != nil {
		return nil, err
	}
	current, err := s.hasCurrentSchema()
	if err == nil && current {
		return s, nil
	}
	if err := errors.Join(err, s.Close()); err != nil {
		return nil, fmt.Errorf("failed to read sqlite database schema: %w", err)
	}
	if err := s.Connect(); err != nil {
		return nil, err
	}
	return s, nil
}

// sqliteModels returns the models that have a table in the database.
func sqliteModels() []any {
	return []any{
		&model.Ipsw{},
		&model.Device{},
		&model.Kernelcache{},
		&model.DyldSharedCache{},
		&model.Macho{},
		&model.Symbol{},
		&model.EntitlementKey{},
		&model.EntitlementValue{},
		&model.Entitlement{},
		&model.Path{},
		&model.Name{},
	}
}

// Connect connects to the database, migrates its schema and compacts it.
func (s *Sqlite) Connect() error {
	if err := s.open(); err != nil {
		return err
	}
	if err := s.optimize(); err != nil {
		return err
	}
	if err := s.db.AutoMigrate(sqliteModels()...); err != nil {
		return err
	}

	// Execute VACUUM after migrations to ensure optimal page layout and compact the database.
	// This is especially important for sql.js-httpvfs performance as it reduces the database
	// file size and improves HTTP_RANGE request efficiency
	if sqlDB, err := s.db.DB(); err == nil {
		if _, err := sqlDB.Exec("VACUUM"); err != nil {
			return fmt.Errorf("failed to execute VACUUM: %w", err)
		}
	}

	return nil
}

func (s *Sqlite) open() (err error) {
	s.db, err = gorm.Open(sqlite.Open(s.URL), &gorm.Config{
		CreateBatchSize:        s.BatchSize,
		SkipDefaultTransaction: true,
		TranslateError:         true,
		Logger:                 logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return fmt.Errorf("failed to connect sqlite database: %w", err)
	}
	return nil
}

// optimize applies sql.js-httpvfs optimizations for better performance with HTTP_RANGE requests
// These settings optimize the database for use with sql.js-httpvfs web interface.
// See: https://github.com/phiresky/sql.js-httpvfs for more details on these optimizations
func (s *Sqlite) optimize() error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return nil
	}

	// Set page size to 1024 bytes - optimal for HTTP_RANGE requests
	if _, err := sqlDB.Exec("PRAGMA page_size = 1024"); err != nil {
		return fmt.Errorf("failed to set page_size pragma: %w", err)
	}

	// Use DELETE journal mode - more compatible with HTTP_RANGE than WAL
	if _, err := sqlDB.Exec("PRAGMA journal_mode = DELETE"); err != nil {
		return fmt.Errorf("failed to set journal_mode pragma: %w", err)
	}

	// Additional optimization: synchronous=NORMAL for better performance while
	// maintaining data integrity
	if _, err := sqlDB.Exec("PRAGMA synchronous = NORMAL"); err != nil {
		return fmt.Errorf("failed to set synchronous pragma: %w", err)
	}
	return nil
}

// hasCurrentSchema reports whether the database has every table, column and
// index of the models, so that migrating it would add nothing.
func (s *Sqlite) hasCurrentSchema() (bool, error) {
	for _, value := range sqliteModels() {
		stmt := &gorm.Statement{DB: s.db}
		if err := stmt.Parse(value); err != nil {
			return false, err
		}
		if current, err := s.hasTable(stmt.Schema); err != nil || !current {
			return false, err
		}
	}
	return true, nil
}

func (s *Sqlite) hasTable(table *schema.Schema) (bool, error) {
	if complete, err := s.hasColumns(table); err != nil || !complete {
		return false, err
	}
	migrator := s.db.Migrator()
	for _, index := range table.ParseIndexes() {
		if !migrator.HasIndex(table.Table, index.Name) {
			return false, nil
		}
	}
	for _, relation := range table.Relationships.Many2Many {
		if complete, err := s.hasColumns(relation.JoinTable); err != nil || !complete {
			return false, err
		}
	}
	return true, nil
}

// hasColumns reports whether the table exists with every column of its schema.
// The driver's HasColumn matches the table's SQL text, so it also accepts a
// longer column name that ends in the wanted one.
func (s *Sqlite) hasColumns(table *schema.Schema) (bool, error) {
	var columns []string
	query := s.db.Raw("SELECT name FROM pragma_table_info(?)", table.Table)
	if err := query.Scan(&columns).Error; err != nil {
		return false, fmt.Errorf("failed to read columns of table %s: %w", table.Table, err)
	}
	for _, want := range table.DBNames {
		isWanted := func(column string) bool { return strings.EqualFold(column, want) }
		if !slices.ContainsFunc(columns, isWanted) {
			return false, nil
		}
	}
	return true, nil
}

// Create creates a new entry in the database.
// It returns ErrAlreadyExists if the key already exists.
func (s *Sqlite) Create(value any) error {
	// if result := s.db.Clauses(clause.OnConflict{DoNothing: true}).Create(value); result.Error != nil {
	if result := s.db.Create(value); result.Error != nil {
		return result.Error
	}
	return nil
}

// Get returns the value for the given key.
// It returns ErrNotFound if the key does not exist.
func (s *Sqlite) Get(key string) (*model.Ipsw, error) {
	i := &model.Ipsw{}
	s.db.First(&i, key)
	return i, nil
}

// GetIpswByName returns the IPSW for the given name.
// It returns ErrNotFound if the key does not exist.
func (s *Sqlite) GetIpswByName(name string) (*model.Ipsw, error) {
	i := &model.Ipsw{Name: name}
	if result := s.db.First(&i); result.Error != nil {
		if errors.Is(result.Error, gorm.ErrRecordNotFound) {
			return nil, model.ErrNotFound
		}
		return nil, result.Error
	}
	return i, nil
}

func (s *Sqlite) GetIPSW(version, build, device string) (*model.Ipsw, error) {
	var ipsw model.Ipsw
	if err := s.db.Joins("JOIN ipsw_devices ON ipsw_devices.ipsw_id = ipsws.id").
		Joins("JOIN devices ON devices.name = ipsw_devices.device_name").
		Where("ipsws.version = ? AND ipsws.buildid = ? AND devices.name = ?", version, build, device).
		First(&ipsw).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, model.ErrNotFound
		}
		return nil, err
	}
	return &ipsw, nil
}

func (s *Sqlite) GetDSC(uuid string) (*model.DyldSharedCache, error) {
	var dsc model.DyldSharedCache
	if err := s.db.Where("uuid = ?", uuid).First(&dsc).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, model.ErrNotFound
		}
		return nil, err
	}
	return &dsc, nil
}

func (s *Sqlite) GetDSCImage(uuid string, address uint64) (*model.Macho, error) {
	var macho model.Macho
	if err := s.db.Joins("JOIN dsc_images ON dsc_images.macho_uuid = machos.uuid").
		Joins("JOIN dyld_shared_caches ON dyld_shared_caches.uuid = dsc_images.dyld_shared_cache_uuid").
		Where("dyld_shared_caches.uuid = ? AND machos.text_start <= ? AND ? < machos.text_end", uuid, address, address).
		First(&macho).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, model.ErrNotFound
		}
		return nil, err
	}
	return &macho, nil
}

func (s *Sqlite) GetMachO(uuid string) (*model.Macho, error) {
	var macho model.Macho
	if err := s.db.Where("uuid = ?", uuid).First(&macho).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, model.ErrNotFound
		}
		return nil, err
	}
	return &macho, nil
}

func (s *Sqlite) GetSymbol(uuid string, address uint64) (*model.Symbol, error) {
	var symbol model.Symbol
	if err := s.db.Joins("JOIN macho_syms ON macho_syms.symbol_id = symbols.id").
		Joins("JOIN machos ON machos.uuid = macho_syms.macho_uuid").
		Where("machos.uuid = ? AND symbols.start <= ? AND ? < symbols.end", uuid, address, address).
		First(&symbol).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, model.ErrNotFound
		}
		return nil, err
	}
	return &symbol, nil
}

func (s *Sqlite) GetSymbols(uuid string) ([]*model.Symbol, error) {
	var syms []*model.Symbol
	if err := s.db.Joins("JOIN macho_syms ON macho_syms.symbol_id = symbols.id").
		Joins("JOIN machos ON machos.uuid = macho_syms.macho_uuid").
		Where("machos.uuid = ?", uuid).
		Find(syms).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, model.ErrNotFound
		}
		return nil, err
	}
	return syms, nil
}

// Set sets the value for the given key.
// It overwrites any previous value for that key.
func (s *Sqlite) Save(value any) error {
	if result := s.db.Save(value); result.Error != nil {
		return result.Error
	}
	return nil
}

// Delete removes the given key.
// It returns ErrNotFound if the key does not exist.
func (s *Sqlite) Delete(key string) error {
	s.db.Delete(&model.Ipsw{}, key)
	return nil
}

// Close closes the database.
// It returns ErrClosed if the database is already closed.
func (s *Sqlite) Close() error {
	db, err := s.db.DB()
	if err != nil {
		return err
	}
	return db.Close()
}

// GetDB returns the underlying GORM database instance
func (s *Sqlite) GetDB() *gorm.DB {
	return s.db
}

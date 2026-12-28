package ent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/blacktop/go-plist"
	"github.com/blacktop/ipsw/internal/db"
	"github.com/blacktop/ipsw/internal/model"
	"github.com/blacktop/ipsw/pkg/info"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// DatabaseService handles entitlement database operations
type DatabaseService struct {
	db     db.Database
	gormDB *gorm.DB
}

// NewDatabaseService creates a new database service
func NewDatabaseService(database db.Database) *DatabaseService {
	ds := &DatabaseService{db: database}

	// Try to get GORM database if available
	switch dbImpl := database.(type) {
	case *db.Sqlite:
		ds.gormDB = dbImpl.GetDB()
	case *db.Postgres:
		ds.gormDB = dbImpl.GetDB()
	}

	return ds
}

// lookupChunkSize keeps each IN query below SQLite's bind-variable limit.
const lookupChunkSize = 500

// StoreEntitlements stores entitlements from a database into the SQLite database
func (ds *DatabaseService) StoreEntitlements(ipswPath string, entDB map[string]string) error {
	return ds.StoreEntitlementsWithInfo(ipswPath, nil, entDB)
}

// StoreEntitlementsWithInfo is [DatabaseService.StoreEntitlements] for a caller
// that already parsed the IPSW. Everything is committed in one transaction.
//
// Args:
//   - ipswPath: the IPSW, or "" for entitlements that come from no IPSW.
//   - ipswInfo: the parsed info of ipswPath; nil parses ipswPath here.
//   - entDB: the entitlement plist of each file path.
func (ds *DatabaseService) StoreEntitlementsWithInfo(
	ipswPath string, ipswInfo *info.Info, entDB map[string]string,
) error {
	record, err := newIPSWRecord(ipswPath, ipswInfo)
	if err != nil {
		return err
	}
	if ds.gormDB == nil {
		return fmt.Errorf("GORM database required for bulk entitlement storage")
	}
	facts := collectEntitlements(entDB)
	return ds.gormDB.Transaction(func(tx *gorm.DB) error {
		if ipswPath != "" {
			if err := upsertIPSW(tx, record); err != nil {
				return err
			}
		}
		if err := storeEntitlementFacts(tx, record.ID, facts); err != nil {
			return fmt.Errorf("failed to bulk store entitlements: %w", err)
		}
		return nil
	})
}

// newIPSWRecord describes the IPSW at ipswPath, or a placeholder for "".
func newIPSWRecord(ipswPath string, ipswInfo *info.Info) (*model.Ipsw, error) {
	if ipswPath == "" {
		// A minimal record for standalone usage
		return &model.Ipsw{
			ID:       generateIPSWIDWithPlatform(model.PlatformIOS, "unknown", "unknown"),
			Version:  "unknown",
			BuildID:  "unknown",
			Platform: model.PlatformIOS,
		}, nil
	}
	if ipswInfo == nil {
		parsed, err := info.Parse(ipswPath)
		if err != nil {
			return nil, fmt.Errorf("failed to parse IPSW info: %w", err)
		}
		ipswInfo = parsed
	}
	manifest := ipswInfo.Plists.BuildManifest
	platform := DetectPlatformFromIPSW(ipswPath, ipswInfo)
	record := &model.Ipsw{
		ID: generateIPSWIDWithPlatform(
			platform, manifest.ProductVersion, manifest.ProductBuildVersion),
		Name:     filepath.Base(ipswPath),
		Version:  manifest.ProductVersion,
		BuildID:  manifest.ProductBuildVersion,
		Platform: platform,
	}
	for _, deviceName := range manifest.SupportedProductTypes {
		record.Devices = append(record.Devices, &model.Device{Name: deviceName})
	}
	return record, nil
}

// upsertIPSW creates the IPSW record, or updates the one with the same ID.
func upsertIPSW(tx *gorm.DB, record *model.Ipsw) error {
	var existing model.Ipsw
	err := tx.Where("id = ?", record.ID).First(&existing).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		if err := tx.Create(record).Error; err != nil {
			return fmt.Errorf("failed to create IPSW record: %w", err)
		}
	case err != nil:
		return fmt.Errorf("failed to check existing IPSW record: %w", err)
	default:
		if err := tx.Model(&existing).Updates(record).Error; err != nil {
			return fmt.Errorf("failed to update IPSW record: %w", err)
		}
	}
	return nil
}

// entLink is one entitlement of one file, before the rows have IDs.
type entLink struct {
	path, key, valueHash string
}

// entFacts are the unique rows of an entitlement database and what links them.
type entFacts struct {
	keys   []model.EntitlementKey
	values []model.EntitlementValue
	paths  []model.Path
	links  []entLink
}

// collectEntitlements decodes each plist once. Paths and keys are visited in
// sorted order, so the rows are inserted in the same order every time. A plist
// that does not decode adds only its path.
func collectEntitlements(entDB map[string]string) entFacts {
	var facts entFacts
	seenKeys, seenValues := make(map[string]bool), make(map[string]bool)
	for _, path := range slices.Sorted(maps.Keys(entDB)) {
		if entDB[path] == "" {
			continue
		}
		facts.paths = append(facts.paths, model.Path{Path: path})
		ents := decodeEntitlements(entDB[path])
		for _, key := range slices.Sorted(maps.Keys(ents)) {
			text, kind := entitlementValue(ents[key])
			hash := createValueHash(kind, text)
			if !seenKeys[key] {
				seenKeys[key] = true
				facts.keys = append(facts.keys, model.EntitlementKey{Key: key})
			}
			if !seenValues[hash] {
				seenValues[hash] = true
				facts.values = append(facts.values,
					model.EntitlementValue{Value: text, ValueType: kind, ValueHash: hash})
			}
			facts.links = append(facts.links, entLink{path: path, key: key, valueHash: hash})
		}
	}
	return facts
}

// decodeEntitlements returns nil for an invalid plist.
func decodeEntitlements(entPlist string) map[string]any {
	ents := make(map[string]any)
	if err := plist.NewDecoder(strings.NewReader(entPlist)).Decode(&ents); err != nil {
		return nil
	}
	return ents
}

// entitlementValue returns the stored text and type of a decoded value.
func entitlementValue(value any) (text, kind string) {
	switch v := value.(type) {
	case bool:
		return strconv.FormatBool(v), "bool"
	case string:
		return v, "string"
	case int, int64, uint64:
		return fmt.Sprintf("%d", v), "number"
	case []any:
		return jsonText(v), "array"
	case map[string]any:
		return jsonText(v), "dict"
	default:
		return fmt.Sprintf("%v", v), "unknown"
	}
}

// jsonText returns "" for a value JSON cannot hold.
func jsonText(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(data)
}

// storeEntitlementFacts inserts the rows that are new and links them to ipswID.
func storeEntitlementFacts(tx *gorm.DB, ipswID string, facts entFacts) error {
	if err := insertNewRows(tx, facts.keys); err != nil {
		return fmt.Errorf("failed to bulk insert unique keys: %w", err)
	}
	if err := insertNewRows(tx, facts.values); err != nil {
		return fmt.Errorf("failed to bulk insert unique values: %w", err)
	}
	if err := insertNewRows(tx, facts.paths); err != nil {
		return fmt.Errorf("failed to bulk insert unique paths: %w", err)
	}
	ids, err := lookupEntitlementIDs(tx, facts)
	if err != nil {
		return err
	}
	if err := insertNewRows(tx, ids.entitlements(ipswID, facts.links)); err != nil {
		return fmt.Errorf("failed to bulk insert entitlement entries: %w", err)
	}
	return nil
}

// insertNewRows bulk inserts rows, leaving those that already exist.
func insertNewRows[T any](tx *gorm.DB, rows []T) error {
	if len(rows) == 0 {
		return nil
	}
	return tx.Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(rows, 1000).Error
}

// entIDs are the row IDs of the paths, keys and value hashes of an ingest.
type entIDs struct {
	paths, keys, values map[string]uint
}

func lookupEntitlementIDs(tx *gorm.DB, facts entFacts) (ids entIDs, err error) {
	ids.keys, err = lookupIDs(tx, "key", facts.keys,
		func(k model.EntitlementKey) (string, uint) { return k.Key, k.ID })
	if err != nil {
		return ids, fmt.Errorf("failed to query unique keys: %w", err)
	}
	ids.values, err = lookupIDs(tx, "value_hash", facts.values,
		func(v model.EntitlementValue) (string, uint) { return v.ValueHash, v.ID })
	if err != nil {
		return ids, fmt.Errorf("failed to query unique values: %w", err)
	}
	ids.paths, err = lookupIDs(tx, "path", facts.paths,
		func(p model.Path) (string, uint) { return p.Path, p.ID })
	if err != nil {
		return ids, fmt.Errorf("failed to query unique paths: %w", err)
	}
	return ids, nil
}

// lookupIDs returns the ID of each of the wanted rows, by the value of column.
func lookupIDs[T any](
	tx *gorm.DB, column string, wanted []T, entry func(T) (string, uint),
) (map[string]uint, error) {
	ids := make(map[string]uint, len(wanted))
	for chunk := range slices.Chunk(wanted, lookupChunkSize) {
		names := make([]string, len(chunk))
		for i, row := range chunk {
			names[i], _ = entry(row)
		}
		var found []T
		if err := tx.Where(column+" IN ?", names).Find(&found).Error; err != nil {
			return nil, err
		}
		for _, row := range found {
			name, id := entry(row)
			ids[name] = id
		}
	}
	return ids, nil
}

// entitlements returns the rows for the links whose parts all have an ID.
func (ids entIDs) entitlements(ipswID string, links []entLink) []model.Entitlement {
	rows := make([]model.Entitlement, 0, len(links))
	for _, link := range links {
		pathID, hasPath := ids.paths[link.path]
		keyID, hasKey := ids.keys[link.key]
		valueID, hasValue := ids.values[link.valueHash]
		if hasPath && hasKey && hasValue {
			rows = append(rows, model.Entitlement{
				IpswID: ipswID, PathID: pathID, KeyID: keyID, ValueID: valueID,
			})
		}
	}
	return rows
}

// generateIPSWIDWithPlatform creates a unique ID for an IPSW based on platform, version and build
func generateIPSWIDWithPlatform(platform model.Platform, version, build string) string {
	return fmt.Sprintf("%s_%s_%s", string(platform), version, build)
}

// createValueHash creates a hash for a value to ensure uniqueness
func createValueHash(valueType, value string) string {
	hashInput := fmt.Sprintf("%s:%s", valueType, value)
	hash := sha256.Sum256([]byte(hashInput))
	// Return first 16 characters of hex-encoded hash for storage optimization
	// This provides 99.999% collision safety while fitting in CHAR(16)
	return hex.EncodeToString(hash[:])[:16]
}

// GetIOSVersions returns all available iOS versions in the database
func (ds *DatabaseService) GetIOSVersions() ([]string, error) {
	if ds.gormDB == nil {
		return nil, fmt.Errorf("GORM database required for version queries")
	}

	var versions []string
	if err := ds.gormDB.Model(&model.Ipsw{}).
		Distinct("version").
		Order("version DESC").
		Pluck("version", &versions).Error; err != nil {
		return nil, fmt.Errorf("failed to get iOS versions: %v", err)
	}

	return versions, nil
}

// SearchEntitlements performs optimized queries for the web UI
func (ds *DatabaseService) SearchEntitlements(version, keyPattern, filePattern string, limit int) ([]*model.Entitlement, error) {
	if ds.gormDB == nil {
		return nil, fmt.Errorf("GORM database required for web search")
	}

	query := ds.gormDB.Model(&model.Entitlement{}).
		Preload("Path").
		Preload("Key").
		Preload("Value").
		Preload("Ipsw")

	// Filter by iOS version using JOIN with ipsws table
	if version != "" {
		query = query.Joins("JOIN ipsws ON ipsws.id = entitlements.ipsw_id").
			Where("ipsws.version = ?", version)
	}

	// Filter by key pattern using JOIN with entitlement_keys table
	if keyPattern != "" {
		query = query.Joins("JOIN entitlement_keys ON entitlement_keys.id = entitlements.key_id").
			Where("entitlement_keys.key LIKE ?", "%"+keyPattern+"%")
	}

	// Filter by file pattern using JOIN with paths table
	if filePattern != "" {
		query = query.Joins("JOIN paths ON paths.id = entitlements.path_id").
			Where("paths.path LIKE ?", "%"+filePattern+"%")
	}

	// Order by path_id for consistent results
	query = query.Order("path_id, key_id")

	// Apply limit
	if limit > 0 {
		query = query.Limit(limit)
	}

	var results []*model.Entitlement
	if err := query.Find(&results).Error; err != nil {
		return nil, fmt.Errorf("failed to search web entitlements: %v", err)
	}

	return results, nil
}

// GetStatistics returns database statistics using the new normalized structure
func (ds *DatabaseService) GetStatistics() (map[string]any, error) {
	if ds.gormDB == nil {
		return nil, fmt.Errorf("statistics not supported with this database type")
	}

	stats := make(map[string]any)

	var ipswCount int64
	if err := ds.gormDB.Model(&model.Ipsw{}).Count(&ipswCount).Error; err != nil {
		return nil, fmt.Errorf("failed to count IPSWs: %v", err)
	}
	stats["ipsw_count"] = ipswCount

	var mappingCount int64
	if err := ds.gormDB.Model(&model.Entitlement{}).Count(&mappingCount).Error; err != nil {
		return nil, fmt.Errorf("failed to count entitlement mappings: %v", err)
	}
	stats["entitlement_mapping_count"] = mappingCount

	var uniqueKeyCount int64
	if err := ds.gormDB.Model(&model.EntitlementKey{}).Count(&uniqueKeyCount).Error; err != nil {
		return nil, fmt.Errorf("failed to count unique keys: %v", err)
	}
	stats["unique_key_count"] = uniqueKeyCount

	var uniqueValueCount int64
	if err := ds.gormDB.Model(&model.EntitlementValue{}).Count(&uniqueValueCount).Error; err != nil {
		return nil, fmt.Errorf("failed to count unique values: %v", err)
	}
	stats["unique_value_count"] = uniqueValueCount

	var uniquePathCount int64
	if err := ds.gormDB.Model(&model.Path{}).Count(&uniquePathCount).Error; err != nil {
		return nil, fmt.Errorf("failed to count unique paths: %v", err)
	}
	stats["unique_path_count"] = uniquePathCount

	// Get top 10 most common entitlement keys
	var topKeys []struct {
		Key   string
		Count int64
	}
	if err := ds.gormDB.Table("entitlements e").
		Joins("JOIN entitlement_keys ek ON ek.id = e.key_id").
		Select("ek.key, COUNT(*) as count").
		Group("ek.key").
		Order("COUNT(*) DESC"). // Use COUNT(*) instead of alias in ORDER BY
		Limit(10).
		Scan(&topKeys).Error; err != nil {
		return nil, fmt.Errorf("failed to get top keys: %v", err)
	}
	stats["top_keys"] = topKeys

	// Get top 10 least common entitlement keys (excluding single occurrences)
	var leastKeys []struct {
		Key   string
		Count int64
	}
	if err := ds.gormDB.Table("entitlements e").
		Joins("JOIN entitlement_keys ek ON ek.id = e.key_id").
		Select("ek.key, COUNT(*) as count").
		Group("ek.key").
		Having("COUNT(*) > 1"). // Use COUNT(*) instead of alias in HAVING clause
		Order("COUNT(*) ASC").  // Use COUNT(*) instead of alias in ORDER BY
		Limit(10).
		Scan(&leastKeys).Error; err != nil {
		return nil, fmt.Errorf("failed to get least common keys: %v", err)
	}
	stats["least_keys"] = leastKeys

	return stats, nil
}

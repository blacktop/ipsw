package diff

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/diff/storage"
	"github.com/blacktop/ipsw/internal/search"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/info"
)

// runIPSWVolumePhases drives the volume-major loop for IPSW mode. See
// runVolumeJobsAcrossSessions for the per-volume orchestration logic; this
// method is the entry point that wires in the concrete Diff state.
//
// When d.store is non-nil (the CLI path that wires up --cache-dir /
// --no-cache) the orchestrator reuses that store so every task in the run
// shares one backend. When nil, a MemoryStore is allocated for the duration
// of the call and closed after finalize; that preserves the test/OTA paths
// that never need cross-run persistence.
func (d *Diff) runIPSWVolumePhases(jobs []Task) error {
	store, cleanup := d.acquireStore()
	if cleanup != nil {
		defer cleanup()
	}
	err := runVolumeJobsAcrossSessions(
		d.Old.Info,
		d.New.Info,
		d.oldSession,
		d.newSession,
		func(typ string) bool { return d.ipswVolumeUnchanged(typ) },
		jobs,
		store,
	)
	if failed, ok := errors.AsType[*failedTasksError](err); ok {
		d.markFailed(failed.tasks...)
	}
	return err
}

// failedTasksError names the tasks that did not produce a complete result.
type failedTasksError struct{ tasks []string }

func (e *failedTasksError) Error() string {
	return "failed tasks: " + strings.Join(e.tasks, ", ")
}

// acquireStore returns the cache backend the orchestrator should use, plus
// an optional cleanup hook. When the CLI installed a shared store via
// SetStore the cleanup is a no-op so the same store survives across the
// volume-major and top-level passes; otherwise an ephemeral MemoryStore is
// allocated and closed on return.
func (d *Diff) acquireStore() (storage.Store, func()) {
	if d.store != nil {
		return d.store, nil
	}
	store := storage.NewMemoryStore()
	return store, func() {
		if err := store.Close(); err != nil {
			log.WithError(err).Warn("failed to close diff store")
		}
	}
}

// runVolumeJobsAcrossSessions executes the volume-major loop. It is the
// pure orchestration helper that runIPSWVolumePhases delegates to; tests
// pass fake sessions and a fake "is volume unchanged" oracle to exercise
// the loop without real mounts.
//
// For each volume type in ipswVolumeOrderMachos it:
//
//  1. Filters jobs to those that need the volume.
//  2. Skips when no job wants it or neither side resolves it.
//  3. Skips when the per-volume short-circuit reports the digests match.
//  4. Mounts both sides at once and lists the files of each once. All
//     MachoVolumeTasks share one scan of the listed Mach-Os, then the
//     remaining MountTasks run sequentially.
//  5. Releases the volume pair (release fires even on scan error).
//
// After the loop, Finalize is called on every job (whether it processed any
// volume or not). Errors are logged per-stage and execution continues so a
// failure in one job does not poison the others. Once every job has run, the
// tasks that failed any stage are returned as a [failedTasksError].
func runVolumeJobsAcrossSessions(
	oldInfo, newInfo *info.Info,
	oldSession, newSession ipswVolumeFileSession,
	volumeUnchanged func(typ string) bool,
	jobs []Task,
	store storage.Store,
) error {
	if len(jobs) == 0 {
		return nil
	}

	// A task whose Setup fails is dropped for the whole run: it never sees a
	// volume and is not finalized. Running a half-initialized task produces
	// garbage (e.g. filesJob emits partial output).
	failed := make(map[string]bool)
	jobs = setupTasks(jobs, store, failed)

	// Cache lifecycle: resolve each CacheableTask's scope, hydrate the ones
	// whose exact (task, version, options, inputs) tuple is already complete
	// in the store, and track per-task errors so a task that fails any step
	// is never marked complete. Hydrated tasks skip the volume walk entirely.
	lc := newCacheLifecycle(oldInfo, newInfo, jobs, store)

	for _, typ := range ipswVolumeOrderMachos {
		active := lc.excludeHydrated(filterJobsByVolume(jobs, typ))
		// Metadata of a volume that no job reads is not looked at.
		if len(active) == 0 {
			continue
		}
		before := volumeSide{"Old", volumeResolves(oldInfo, typ), oldSession}
		after := volumeSide{"New", volumeResolves(newInfo, typ), newSession}
		if skipVolumePair(typ, before, after, volumeUnchanged) {
			continue
		}

		errs, errored := processVolumePair(typ, before, after, active)
		lc.markErrored(errored)
		maps.Copy(failed, errored)
		if errs != nil {
			log.WithError(errs).Errorf("failed to process %s volume", volumeLabel(typ))
		}
	}

	finalizeTasks(jobs, lc, failed)

	// Persist freshly-walked cacheable tasks and stamp their completion
	// sentinel. Hydrated tasks already have their rows and completion sentinel
	// in the store, so persistAndComplete skips them; tasks with any recorded
	// error are skipped so a stale result is never served.
	lc.persistAndComplete(store)
	if len(failed) == 0 {
		return nil
	}
	return &failedTasksError{tasks: slices.Sorted(maps.Keys(failed))}
}

// skipVolumePair reports whether neither side has the volume or both have the
// same one.
func skipVolumePair(typ string, before, after volumeSide, unchanged func(typ string) bool) bool {
	if !before.present && !after.present {
		return true
	}
	if unchanged == nil || !unchanged(typ) {
		return false
	}
	utils.Indent(log.Info, 2)(
		fmt.Sprintf("Skipping %s volume (DMG digest unchanged)", volumeLabel(typ)))
	return true
}

// finalizeTasks runs Finalize for EVERY task, hydrated or not. A freshly-walked
// task folds its per-volume scan state here; a hydrated task takes its Finalize
// hydrate-branch and publishes the cached result to the Diff (e.g.
// machosJob.Finalize sets j.d.Machos = j.hydrated). Skipping Finalize for
// hydrated tasks would leave their Diff field at the zero value, serving empty
// output on every cache hit.
func finalizeTasks(jobs []Task, lc *cacheLifecycle, failed map[string]bool) {
	for _, job := range jobs {
		if err := finalizeTask(job); err != nil {
			lc.markErrored(map[string]bool{job.Name(): true})
			failed[job.Name()] = true
			log.WithError(err).Errorf("failed to finalize %s job", job.Name())
		}
	}
}

// setupTasks runs each task's setup hook and returns only the tasks that
// initialized successfully. A task whose Setup errors is logged, recorded in
// failed, and dropped from the run so it never processes a volume or finalizes
// with partial state. Tasks with no setup hook pass through unchanged.
func setupTasks(jobs []Task, store storage.Store, failed map[string]bool) []Task {
	out := make([]Task, 0, len(jobs))
	for _, job := range jobs {
		if s, ok := job.(TaskSetup); ok {
			if err := s.Setup(store); err != nil {
				log.WithError(err).Errorf("disabling %s job: setup failed", job.Name())
				failed[job.Name()] = true
				continue
			}
		}
		out = append(out, job)
	}
	return out
}

// finalizeTask calls Finalize if t is a [VolumeTask].
func finalizeTask(t Task) error {
	if vt, ok := t.(VolumeTask); ok {
		return vt.Finalize()
	}
	return nil
}

func filterJobsByVolume(jobs []Task, typ string) []Task {
	out := make([]Task, 0, len(jobs))
	for _, j := range jobs {
		if taskNeedsVolume(j, typ) {
			out = append(out, j)
		}
	}
	return out
}

// taskNeedsVolume reports whether a Task wants the given volume type. One that
// is not a [VolumeTask] never sees a volume.
func taskNeedsVolume(t Task, typ string) bool {
	vt, ok := t.(VolumeTask)
	return ok && vt.Needs(typ)
}

// volumeSide is one input of a volume pair.
type volumeSide struct {
	name    string // "Old" or "New"
	present bool   // the IPSW metadata resolves the volume
	session ipswVolumeFileSession
}

// mount returns the root of typ, or "" when this side lacks the volume.
func (s volumeSide) mount(typ string) (string, error) {
	if !s.present {
		return "", nil
	}
	if s.session == nil {
		return "", fmt.Errorf("%s IPSW mount session is not initialized", s.name)
	}
	root, err := s.session.Root(typ)
	if err != nil {
		return "", fmt.Errorf("failed to mount %s %s volume: %w", s.name, typ, err)
	}
	return root, nil
}

// mountFallback asks the session to resolve a volume this side lacks:
// mount.Session.Root("sys") falls back to the filesystem DMG on pre-cryptex
// IPSWs. A failure is only logged; the requesting task errors downstream on the
// empty root.
func (s volumeSide) mountFallback(typ string) string {
	if s.present || s.session == nil {
		return ""
	}
	root, err := s.session.Root(typ)
	if err != nil {
		log.WithError(err).Warnf("failed to mount %s %s fallback volume", s.name, typ)
		return ""
	}
	return root
}

func (s volumeSide) release(typ string) error {
	if s.session == nil {
		return nil
	}
	if err := s.session.Release(typ); err != nil {
		return fmt.Errorf("failed to release %s %s volume: %w", s.name, typ, err)
	}
	return nil
}

// runPair runs both funcs at once and returns when both are done.
func runPair(before, after func()) {
	var group sync.WaitGroup
	group.Go(before)
	group.Go(after)
	group.Wait()
}

// mountVolumePair mounts typ on both sides at once. It waits for both, so when
// one side fails the other is not left half-mounted and can be released. The
// fallback roots are mounted only when both sides are fine.
func mountVolumePair(typ string, before, after volumeSide, fallback bool) (volumeRoots, error) {
	var roots volumeRoots
	var oldErr, newErr error
	runPair(
		func() { roots.old, oldErr = before.mount(typ) },
		func() { roots.new, newErr = after.mount(typ) },
	)
	err := errors.Join(oldErr, newErr)
	if err == nil && fallback {
		runPair(
			func() { roots.oldFallback = before.mountFallback(typ) },
			func() { roots.newFallback = after.mountFallback(typ) },
		)
	}
	return roots, err
}

// processVolumePair mounts the requested volume on both sides, runs the
// Mach-O scan plus any remaining MountTasks, then releases the
// pair. Release fires even when a mount or task errors so we never leak a
// mount, and it covers fallback mounts too.
//
// The returned errored set names the tasks whose work for this volume failed
// (mount, scan, or per-volume hook). The orchestrator uses it to keep those
// tasks from being marked complete in the cache. A mount failure poisons
// every active task for the volume because none of them saw the data.
func processVolumePair(
	typ string, before, after volumeSide, jobs []Task,
) (error, map[string]bool) {
	utils.Indent(log.Info, 2)(fmt.Sprintf("Scanning %s volume", volumeLabel(typ)))

	errored := make(map[string]bool)
	var scanErrs []error
	roots, mountErr := mountVolumePair(typ, before, after, sessionFallbackWanted(jobs, typ))
	if mountErr == nil {
		scanErrs = runVolumeTasks(typ, roots, jobs)
		for _, err := range scanErrs {
			if name, ok := taskNameFromError(err); ok {
				errored[name] = true
			}
		}
	} else {
		// No task processed the volume, so every active task is incomplete.
		for _, j := range jobs {
			errored[j.Name()] = true
		}
	}

	releaseErr := errors.Join(before.release(typ), after.release(typ))

	return errors.Join(mountErr, errors.Join(scanErrs...), releaseErr), errored
}

// volumeRoots carries the mounted roots for one volume pass. old/new are the
// strict per-volume mounts (empty when the side lacks the volume);
// oldFallback/newFallback are session-resolved roots for absent sides,
// populated only when an active [SessionFallbackTask] asked for them and
// handed only to such tasks.
type volumeRoots struct {
	old, new                 string
	oldFallback, newFallback string
}

// sessionFallbackWanted reports whether any active job wants the session-
// resolved fallback root for absent sides of this volume.
func sessionFallbackWanted(jobs []Task, typ string) bool {
	for _, j := range jobs {
		if f, ok := j.(SessionFallbackTask); ok && f.WantsSessionFallback(typ) {
			return true
		}
	}
	return false
}

// runVolumeTasks feeds the MachoVolumeTasks from one shared scan, then runs any
// remaining MountTasks sequentially. A task that implements both interfaces is
// treated as a MachoVolumeTask.
func runVolumeTasks(typ string, roots volumeRoots, jobs []Task) []error {
	// Resolve every mount root to its filesystem root (<mount>/root on
	// APFS-FUSE) once so the Mach-O scan and every MountTask key their entries
	// against the same path. Without it, MountTasks surface a spurious
	// top-level "root/" volume. MountedFilesystemRoot is a no-op for roots
	// already at the filesystem root.
	roots = normalizeVolumeRoots(roots)

	var machoTasks []MachoVolumeTask
	var mountTasks []MountTask
	listed := false
	for _, j := range jobs {
		switch task := j.(type) {
		case MachoVolumeTask:
			machoTasks = append(machoTasks, task)
		case MountTask:
			mountTasks = append(mountTasks, task)
		default:
			log.Warnf("%s job is neither MachoVolumeTask nor MountTask; skipping", j.Name())
		}
		listed = listed || readsListing(j)
	}
	before, after := volumeTree{root: roots.old}, volumeTree{root: roots.new}
	if listed {
		runPair(before.list, after.list)
	}
	errs := runMachoTasks(typ, before, after, machoTasks)
	return append(errs, runMountTasks(typ, roots, before, after, mountTasks)...)
}

// readsListing reports whether t takes its files from a listed [volumeTree].
func readsListing(t Task) bool {
	switch t.(type) {
	case MachoPairTask, VolumeTreeTask:
		return true
	}
	return false
}

// machoVolumeWalk is the shared Mach-O scan of one volume pair. A task that
// fails is disabled for the rest of the volume, both sides and EndVolume
// included, so it never mixes in a half-populated old side.
type machoVolumeWalk struct {
	typ      string
	tasks    []MachoVolumeTask
	disabled map[string]bool
	errs     []error
}

// runMachoTasks scans both sides at once for the paired tasks, which need them
// listed, and walks one after the other for the rest. Each returned error starts
// with the name of the task it belongs to.
func runMachoTasks(typ string, before, after volumeTree, tasks []MachoVolumeTask) []error {
	w := &machoVolumeWalk{typ: typ, tasks: tasks, disabled: make(map[string]bool, len(tasks))}
	for _, task := range tasks {
		if err := task.BeginVolume(typ); err != nil {
			w.disable(task.Name())
			w.errs = append(w.errs, fmt.Errorf("%s: BeginVolume(%s): %w", task.Name(), typ, err))
		}
	}
	w.scanPairs(before, after)
	w.walk(before.root, SideOld)
	w.walk(after.root, SideNew)
	for _, task := range tasks {
		if w.disabled[task.Name()] {
			continue
		}
		if err := task.EndVolume(typ); err != nil {
			w.disable(task.Name())
			w.errs = append(w.errs, fmt.Errorf("%s: EndVolume(%s): %w", task.Name(), typ, err))
		}
	}
	return w.errs
}

func (w *machoVolumeWalk) disable(name string) {
	w.disabled[name] = true
	for _, task := range w.tasks {
		if task.Name() == name {
			abortMachoVolume(task, w.typ)
		}
	}
}

func (w *machoVolumeWalk) walk(root string, side Side) {
	if root == "" {
		return
	}
	err := search.ForEachMachoInMountMulti(root, w.handlers(side))
	if err == nil {
		return
	}
	for _, perTask := range splitJoinedErrors(err) {
		name, ok := taskNameFromError(perTask)
		if !ok {
			w.errs = append(w.errs, fmt.Errorf("%s mount %s: %w", side, root, perTask))
			continue
		}
		w.disable(name)
		// Keep the task name as the leading prefix so the orchestrator can
		// attribute the failure back to the task (and skip its cache
		// completion sentinel).
		w.errs = append(w.errs, fmt.Errorf("%s: %s mount %s: %w", name, side, root, perTask))
	}
}

func (w *machoVolumeWalk) handlers(side Side) []search.NamedMachoScanHandler {
	var handlers []search.NamedMachoScanHandler
	for _, task := range w.tasks {
		mw, ok := task.(MachoWalkTask)
		if !ok || w.disabled[task.Name()] {
			continue
		}
		if h := mw.MachoHandler(w.typ, side); h != nil {
			handlers = append(handlers, search.NamedMachoScanHandler{
				Task: task.Name(), Handle: h, Select: machoSelector(task)})
		}
	}
	return handlers
}

// machoSelector returns nil if t takes the default slice.
func machoSelector(t Task) search.MachoSliceSelector {
	if task, ok := t.(interface {
		MachoSelector() search.MachoSliceSelector
	}); ok {
		return task.MachoSelector()
	}
	return nil
}

// runMountTasks hands the trees, whose roots are those of the volume, to the
// tasks that take them.
func runMountTasks(
	typ string, roots volumeRoots, before, after volumeTree, tasks []MountTask,
) []error {
	var errs []error
	for _, mt := range tasks {
		var err error
		if f, ok := mt.(SessionFallbackTask); ok && f.WantsSessionFallback(typ) {
			err = mt.ProcessVolume(typ,
				cmp.Or(roots.old, roots.oldFallback), cmp.Or(roots.new, roots.newFallback))
		} else if tt, ok := mt.(VolumeTreeTask); ok {
			err = tt.ProcessTrees(typ, before, after)
		} else {
			err = mt.ProcessVolume(typ, roots.old, roots.new)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", mt.Name(), err))
		}
	}
	return errs
}

// volumeTree is a mounted root and, once listed, the files in it. The zero
// value is an absent side, which has no files.
type volumeTree struct {
	root   string
	listed bool
	files  []string // paths [search.WalkFilesInRoot] visits, in its order
	err    error    // what ended the listing early
}

// hostVolumeFile is written by macOS some moments after it mounts a volume. A
// listing may be too early to see it on one of the sides.
const hostVolumeFile = ".fseventsd/fseventsd-uuid"

// list walks the root so that every later walk repeats the result, which does
// not have the [hostVolumeFile].
func (t *volumeTree) list() {
	if t.root == "" {
		return
	}
	ignored := filepath.Join(t.root, hostVolumeFile)
	t.err = search.WalkFilesInRoot(t.root, func(path string) error {
		if path != ignored {
			t.files = append(t.files, path)
		}
		return nil
	})
	t.listed = true
}

// openRoot returns nil if there are no listed files to open.
func (t volumeTree) openRoot() (*os.Root, error) {
	if len(t.files) == 0 {
		return nil, nil
	}
	return os.OpenRoot(t.root)
}

// walk is [search.WalkFilesInRoot] for the root: a listed tree replays its
// files, then the error that ended the listing; any other tree is read now.
func (t volumeTree) walk(visit func(path string) error) error {
	if t.root == "" {
		return nil
	}
	if !t.listed {
		return search.WalkFilesInRoot(t.root, visit)
	}
	for _, path := range t.files {
		if err := visit(path); err != nil {
			return err
		}
	}
	return t.err
}

// normalizeVolumeRoots resolves each non-empty mount root to its filesystem
// root via utils.MountedFilesystemRoot, so APFS-FUSE mounts descend into
// <mount>/root. It is a no-op for roots already at the filesystem root and for
// empty (absent-side) roots.
func normalizeVolumeRoots(r volumeRoots) volumeRoots {
	norm := func(p string) string {
		if p == "" {
			return ""
		}
		return utils.MountedFilesystemRoot(p)
	}
	r.old, r.new = norm(r.old), norm(r.new)
	r.oldFallback, r.newFallback = norm(r.oldFallback), norm(r.newFallback)
	return r
}

func abortMachoVolume(task MachoVolumeTask, typ string) {
	if aborter, ok := task.(MachoVolumeAborter); ok {
		aborter.AbortVolume(typ)
	}
}

// splitJoinedErrors flattens an [errors.Join] result back into its
// constituent errors so per-task attribution survives a join.
func splitJoinedErrors(err error) []error {
	type joined interface{ Unwrap() []error }
	if j, ok := err.(joined); ok {
		out := j.Unwrap()
		if len(out) > 0 {
			return out
		}
	}
	return []error{err}
}

// taskNameFromError extracts the task-name prefix that
// [search.ForEachMachoInMountMulti] uses to attribute per-handler
// failures, so the orchestrator can mark the task disabled across the
// remainder of this volume.
func taskNameFromError(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	msg := err.Error()
	if i := strings.Index(msg, ": "); i > 0 {
		return msg[:i], true
	}
	return "", false
}

// runTopLevelTasks invokes Parse on each supplied top-level task. A MemoryStore
// is allocated for the duration of the call and closed afterward, providing the
// same [TaskSetup] surface mount-based jobs receive. Parse errors are logged and
// collected while the loop continues so a single failure does not poison sibling
// tasks. The collected errors are returned after successful siblings persist.
//
// The cache lifecycle mirrors runVolumeJobsAcrossSessions exactly: after
// setup, resolve each CacheableTask's scope and hydrate the hits; a hydrated
// task has its result published by Hydrate, so its Parse is skipped. Fresh
// tasks Parse, then persistAndComplete writes their rows and stamps the
// completion sentinel. A fully-cached warm rerun therefore runs ZERO Parse
// work for every cacheable top-level task.
//
// Top-level tasks (kexts / kdks / firmwares / iboot / sandbox) run BEFORE
// the volume-major orchestrator today because the kernelcache parse
// produces state (Kernel.Path, sameKernel) that the sandbox task and the
// mount-based jobs may consult. The future shape (post-cache landing)
// moves them after MountTask Finalize per the migration plan.
func (d *Diff) runTopLevelTasks(ctx context.Context, tasks []TopLevelTask) error {
	if len(tasks) == 0 {
		return nil
	}
	store, cleanup := d.acquireStore()
	if cleanup != nil {
		defer cleanup()
	}

	for _, t := range tasks {
		if s, ok := t.(TaskSetup); ok {
			if err := s.Setup(store); err != nil {
				log.WithError(err).Errorf("failed to set up %s task", t.Name())
			}
		}
	}

	// Cache lifecycle: resolve each CacheableTask's scope, hydrate the ones
	// whose exact (task, version, options, inputs) tuple is already complete
	// in the store, and track per-task errors so a task that fails any step is
	// never marked complete. Hydrated tasks have their result published by
	// Hydrate, so their Parse is skipped entirely.
	lc := newCacheLifecycle(d.Old.Info, d.New.Info, topLevelTasksAsTaskSlice(tasks), store)
	var parseErrs []error

	for _, t := range tasks {
		if lc.isHydrated(t) {
			continue
		}
		if err := t.Parse(ctx, d); err != nil {
			// A skip is never cached, so every run reports it again.
			lc.markErrored(map[string]bool{t.Name(): true})
			if skipped, ok := errors.AsType[*skippedError](err); ok {
				log.Warnf("Skipping %s: %s", t.Name(), skipped.reason)
				d.markSkipped(t.Name(), skipped.reason)
				continue
			}
			d.markFailed(t.Name())
			log.WithError(err).Errorf("failed to parse %s", t.Name())
			parseErrs = append(parseErrs, fmt.Errorf("failed to parse %s: %w", t.Name(), err))
		}
	}

	// Persist freshly-parsed cacheable tasks and stamp their completion
	// sentinel. Hydrated tasks already have their rows and sentinel; tasks with
	// any recorded error are skipped so a stale result is never served.
	lc.persistAndComplete(store)

	for _, t := range tasks {
		if c, ok := t.(TaskCleanup); ok {
			if err := c.Cleanup(); err != nil {
				log.WithError(err).Warnf("failed to clean up %s task", t.Name())
			}
		}
	}
	return errors.Join(parseErrs...)
}

// topLevelTasksAsTaskSlice widens a []TopLevelTask to the []Task the
// volume-agnostic cache lifecycle consumes. Every TopLevelTask embeds Task,
// so the conversion is a straight copy.
func topLevelTasksAsTaskSlice(tasks []TopLevelTask) []Task {
	out := make([]Task, len(tasks))
	for i, t := range tasks {
		out[i] = t
	}
	return out
}

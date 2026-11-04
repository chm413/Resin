package geoip

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
	"github.com/robfig/cron/v3"

	"github.com/Resinat/Resin/internal/netutil"
)

// GeoReader abstracts the GeoIP database reader (e.g., maxminddb reader).
// This interface allows different implementations and simplifies testing.
type GeoReader interface {
	Lookup(ip netip.Addr) string
	Close() error
}

// Detail holds a richer lookup result used by IP-type classification.
//
// Country is the observed/geolocated country (falling back to the registered
// country when the database has no observation). RegisteredCountry is the
// country in which the ISP registered the network — the MaxMind
// `registered_country` field. Comparing the two is the standard
// native-vs-broadcast heuristic.
type Detail struct {
	Country           string
	RegisteredCountry string
}

// DetailReader is an optional capability implemented by readers that can
// expose both observed and registered country.
type DetailReader interface {
	LookupDetail(ip netip.Addr) Detail
}

// OpenFunc opens a GeoIP database file and returns a GeoReader.
type OpenFunc func(path string) (GeoReader, error)

// noOpReader is a placeholder reader that returns "" for all lookups.
type noOpReader struct{}

func (noOpReader) Lookup(_ netip.Addr) string { return "" }
func (noOpReader) Close() error               { return nil }

// NoOpOpen is a placeholder OpenFunc for tests. Always returns a reader
// that returns empty string.
func NoOpOpen(_ string) (GeoReader, error) { return noOpReader{}, nil }

type mmdbReader struct {
	reader *maxminddb.Reader
}

type mmdbCountryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	RegisteredCountry struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"registered_country"`
}

func (m *mmdbReader) Lookup(ip netip.Addr) string {
	d := m.LookupDetail(ip)
	return d.Country
}

func (m *mmdbReader) LookupDetail(ip netip.Addr) Detail {
	if m == nil || m.reader == nil || !ip.IsValid() {
		return Detail{}
	}
	ip = ip.Unmap()
	var record mmdbCountryRecord
	if err := m.reader.Lookup(net.IP(ip.AsSlice()), &record); err != nil {
		return Detail{}
	}
	observed := normalizeISOCode(record.Country.ISOCode)
	registered := normalizeISOCode(record.RegisteredCountry.ISOCode)
	if observed == "" {
		observed = registered
	}
	return Detail{Country: observed, RegisteredCountry: registered}
}

// normalizeISOCode accepts only real two-letter country codes.
//
// Routing-classification databases (for example MetaCubeX country.mmdb)
// overload country.iso_code with category labels such as "CLOUDFLARE" or
// "TOR" and omit registered_country entirely. Passing those through would
// pollute region filters and make native/broadcast look like real answers,
// so anything that is not two ASCII letters is treated as "unknown".
func normalizeISOCode(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	if len(code) != 2 {
		return ""
	}
	for i := 0; i < len(code); i++ {
		if code[i] < 'a' || code[i] > 'z' {
			return ""
		}
	}
	return code
}

func (m *mmdbReader) Close() error {
	if m == nil || m.reader == nil {
		return nil
	}
	return m.reader.Close()
}

// MMDBOpen opens a MaxMind-compatible mmdb database.
func MMDBOpen(path string) (GeoReader, error) {
	reader, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	return &mmdbReader{reader: reader}, nil
}

// SingBoxOpen is kept as a compatibility alias; use MMDBOpen for generic mmdb.
func SingBoxOpen(path string) (GeoReader, error) {
	return MMDBOpen(path)
}

// ServiceConfig configures the GeoIP service.
type ServiceConfig struct {
	CacheDir       string             // directory where country.mmdb is stored
	DBFilename     string             // default "country.mmdb"
	UpdateSchedule string             // cron expression, default "0 7 * * *"
	OpenDB         OpenFunc           // function to open the database
	Downloader     netutil.Downloader // shared downloader for fetching releases
	// DBURL, when non-empty, downloads the database straight from this URL
	// instead of resolving a GitHub release asset.
	//
	// This exists because the release used historically (MetaCubeX
	// meta-rules-dat) publishes a *routing classification* database: its
	// country.iso_code holds labels like "CLOUDFLARE"/"TOR" and it has no
	// registered_country field, so native/broadcast can never be derived
	// from it.
	DBURL string
	// DBDigest is an optional "sha256:<hex>" digest enforced on DBURL
	// downloads. Empty means HTTPS transport integrity only.
	DBDigest string
}

// ReleaseAPIURL is the GitHub API endpoint for the latest MetaCubeX rules release.
const ReleaseAPIURL = "https://api.github.com/repos/MetaCubeX/meta-rules-dat/releases/latest"

// Service provides GeoIP lookup with hot-reloading via RWMutex.
type Service struct {
	mu     sync.RWMutex
	reader GeoReader // nil until first load

	cacheDir    string
	dbFilename  string
	openDB      OpenFunc
	downloader  netutil.Downloader
	dbURL       string
	dbDigest    string
	cron        *cron.Cron
	cronEntryID cron.EntryID
	updateMu    sync.Mutex // serializes UpdateNow calls
	lifeCtx     context.Context
	lifeCancel  context.CancelFunc
}

func (s *Service) isStopped() bool {
	if s.lifeCtx == nil {
		return false
	}
	select {
	case <-s.lifeCtx.Done():
		return true
	default:
		return false
	}
}

// NewService creates a new GeoIP service.
func NewService(cfg ServiceConfig) *Service {
	if cfg.DBFilename == "" {
		cfg.DBFilename = "country.mmdb"
	}
	if cfg.UpdateSchedule == "" {
		cfg.UpdateSchedule = "0 7 * * *"
	}
	c := cron.New()
	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	s := &Service{
		cacheDir:   cfg.CacheDir,
		dbFilename: cfg.DBFilename,
		dbURL:      strings.TrimSpace(cfg.DBURL),
		dbDigest:   strings.TrimSpace(cfg.DBDigest),
		openDB:     cfg.OpenDB,
		downloader: cfg.Downloader,
		cron:       c,
		lifeCtx:    lifeCtx,
		lifeCancel: lifeCancel,
	}

	// Schedule periodic updates.
	entryID, err := c.AddFunc(cfg.UpdateSchedule, func() {
		if err := s.UpdateNow(); err != nil {
			log.Printf("[geoip] scheduled update failed: %v", err)
		}
	})
	if err != nil {
		log.Printf("[geoip] invalid cron expression %q: %v", cfg.UpdateSchedule, err)
	} else {
		s.cronEntryID = entryID
	}

	return s
}

// Start loads the initial database (if present), checks for staleness
// against the cron schedule, and starts the cron scheduler.
func (s *Service) Start() error {
	dbPath := filepath.Join(s.cacheDir, s.dbFilename)
	info, err := os.Stat(dbPath)
	if err == nil {
		// Load existing database.
		loadErr := s.reloadReader(dbPath)
		if loadErr != nil {
			log.Printf("[geoip] failed to load initial db: %v", loadErr)
		}

		switch {
		case loadErr == nil && !s.readerHasGeoData() && time.Since(info.ModTime()) > geoDataRefreshCooldown:
			// Migration path: databases written before the default source was
			// fixed carry no ISO country data, so native/broadcast would stay
			// broken forever. Re-download once instead of waiting for the cron.
			log.Println("[geoip] loaded database has no ISO country data; forcing background update")
			go func() {
				if err := s.UpdateNow(); err != nil {
					log.Printf("[geoip] corrective update failed: %v", err)
				}
			}()
		case s.isStale(info.ModTime()):
			log.Println("[geoip] database is stale, triggering background update")
			go func() {
				if err := s.UpdateNow(); err != nil {
					log.Printf("[geoip] startup update failed: %v", err)
				}
			}()
		}
	} else if os.IsNotExist(err) {
		// No local database at all — download immediately in background.
		log.Println("[geoip] no local database found, triggering background download")
		go func() {
			if err := s.UpdateNow(); err != nil {
				log.Printf("[geoip] initial download failed: %v", err)
			}
		}()
	} else {
		return fmt.Errorf("geoip: stat db %s: %w", dbPath, err)
	}
	s.cron.Start()
	return nil
}

// geoDataRefreshCooldown bounds how often a startup can force a corrective
// download for a database that carries no ISO country data. Prevents a
// restart loop from hammering the mirror when the configured source is itself
// a classification database.
const geoDataRefreshCooldown = 6 * time.Hour

// readerHasGeoData probes the loaded database with a well-known address to see
// whether it can answer country questions at all.
func (s *Service) readerHasGeoData() bool {
	s.mu.RLock()
	reader := s.reader
	s.mu.RUnlock()
	if reader == nil {
		return false
	}
	dr, ok := reader.(DetailReader)
	if !ok {
		return false
	}
	d := dr.LookupDetail(netip.MustParseAddr("8.8.8.8"))
	return d.Country != "" || d.RegisteredCountry != ""
}

// isStale returns true if the file's mtime is older than the expected
// cron schedule interval. Uses 2× the gap between two consecutive cron
// firings to tolerate jitter. Falls back to 32 days if the schedule
// cannot be determined.
func (s *Service) isStale(modTime time.Time) bool {
	entry := s.cron.Entry(s.cronEntryID)
	if entry.ID == 0 || entry.Schedule == nil {
		// Cron not configured — fall back to conservative default.
		return time.Since(modTime) > 32*24*time.Hour
	}

	// Compute the gap between two consecutive firings.
	now := time.Now()
	next := entry.Schedule.Next(now)
	nextNext := entry.Schedule.Next(next)
	interval := nextNext.Sub(next)
	if interval <= 0 {
		interval = 32 * 24 * time.Hour
	}

	// Stale if mtime is older than 2× the interval.
	return time.Since(modTime) > 2*interval
}

// Stop stops the cron scheduler and closes the reader.
func (s *Service) Stop() {
	if s.lifeCancel != nil {
		s.lifeCancel()
	}

	if s.cron != nil {
		// Wait for in-flight scheduled jobs to finish.
		<-s.cron.Stop().Done()
	}

	// Serialize Stop with UpdateNow to prevent post-stop reader reload.
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	s.mu.Lock()
	r := s.reader
	s.reader = nil
	s.mu.Unlock()
	if r != nil {
		r.Close()
	}
}

// Lookup returns the country code for the given IP address.
// Thread-safe: holds RLock for the entire duration of the lookup.
func (s *Service) Lookup(ip netip.Addr) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return ""
	}
	return s.reader.Lookup(ip)
}

// LookupDetail returns observed + registered country when the underlying
// reader supports it. Readers without detail support fall back to Lookup.
func (s *Service) LookupDetail(ip netip.Addr) Detail {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return Detail{}
	}
	if dr, ok := s.reader.(DetailReader); ok {
		return dr.LookupDetail(ip)
	}
	return Detail{Country: s.reader.Lookup(ip)}
}

// releaseAsset represents a GitHub release asset.
type releaseAsset struct {
	Name               string  `json:"name"`
	Digest             *string `json:"digest"`
	BrowserDownloadURL string  `json:"browser_download_url"`
}

// releaseInfo represents a GitHub release.
type releaseInfo struct {
	TagName string         `json:"tag_name"`
	Assets  []releaseAsset `json:"assets"`
}

// fetchDatabase returns the database bytes plus the expected SHA256 digest
// (empty when the source does not publish one).
//
// Two modes: a direct URL when configured, otherwise the GitHub release asset
// lookup, which requires the release to publish a digest.
func (s *Service) fetchDatabase(ctx context.Context) ([]byte, string, error) {
	if s.dbURL != "" {
		data, err := s.downloader.Download(ctx, s.dbURL)
		if err != nil {
			return nil, "", fmt.Errorf("geoip: download db: %w", err)
		}
		return data, parseSHA256Digest(s.dbDigest), nil
	}

	releaseBody, err := s.downloader.Download(ctx, ReleaseAPIURL)
	if err != nil {
		return nil, "", fmt.Errorf("geoip: fetch release info: %w", err)
	}

	var release releaseInfo
	if err := json.Unmarshal(releaseBody, &release); err != nil {
		return nil, "", fmt.Errorf("geoip: parse release info: %w", err)
	}

	assetURL, digest := "", ""
	for _, a := range release.Assets {
		if a.Name == s.dbFilename {
			assetURL = a.BrowserDownloadURL
			if a.Digest != nil {
				digest = *a.Digest
			}
		}
	}
	if assetURL == "" {
		return nil, "", fmt.Errorf("geoip: asset %q not found in release %s", s.dbFilename, release.TagName)
	}
	expectedHash := parseSHA256Digest(digest)
	if expectedHash == "" {
		return nil, "", fmt.Errorf("geoip: asset %q missing valid sha256 digest in release %s", s.dbFilename, release.TagName)
	}

	data, err := s.downloader.Download(ctx, assetURL)
	if err != nil {
		return nil, "", fmt.Errorf("geoip: download db: %w", err)
	}
	return data, expectedHash, nil
}

// UpdateNow downloads the latest GeoIP database from GitHub, verifies SHA256,
// atomically replaces the local file, and hot-reloads the reader.
// Serialized via updateMu to prevent concurrent temp file races.
func (s *Service) UpdateNow() error {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	if s.isStopped() {
		return context.Canceled
	}

	if s.downloader == nil {
		return fmt.Errorf("geoip: no downloader configured")
	}

	parent := context.Background()
	if s.lifeCtx != nil {
		parent = s.lifeCtx
	}
	ctx := parent
	if err := ctx.Err(); err != nil {
		return err
	}

	// 1. Fetch database bytes and the expected digest (when available).
	dbData, expectedHash, err := s.fetchDatabase(ctx)
	if err != nil {
		return err
	}

	tmpFile, err := os.CreateTemp(s.cacheDir, s.dbFilename+".tmp.*")
	if err != nil {
		return fmt.Errorf("geoip: create temp: %w", err)
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(dbData); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("geoip: write temp: %w", err)
	}
	tmpFile.Close()
	// Clean up temp on any error after this point.
	defer func() {
		os.Remove(tmpPath) // no-op if already renamed
	}()

	// 4. Verify SHA256 when the source publishes a digest.
	if expectedHash != "" {
		if err := VerifySHA256(tmpPath, expectedHash); err != nil {
			return err
		}
	}

	// 5. Atomic rename.
	if err := ctx.Err(); err != nil {
		return err
	}
	dbPath := filepath.Join(s.cacheDir, s.dbFilename)
	if err := os.Rename(tmpPath, dbPath); err != nil {
		return fmt.Errorf("geoip: atomic replace: %w", err)
	}

	// 6. Hot-reload reader.
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.reloadReader(dbPath)
}

// reloadReader atomically replaces the current reader with a new one.
// Safe: RLock holders finish before old reader is closed.
func (s *Service) reloadReader(path string) error {
	if s.openDB == nil {
		return fmt.Errorf("geoip: no OpenDB function configured")
	}
	newReader, err := s.openDB(path)
	if err != nil {
		return fmt.Errorf("geoip: open %s: %w", path, err)
	}
	if _, ok := newReader.(DetailReader); !ok {
		log.Printf("[geoip] warning: reader for %s has no detail support; "+
			"native/broadcast classification will stay unknown", path)
	} else if d := newReader.(DetailReader).LookupDetail(netip.MustParseAddr("8.8.8.8")); d.Country == "" && d.RegisteredCountry == "" {
		log.Printf("[geoip] warning: %s carries no ISO country data (likely a routing "+
			"classification database); native/broadcast will stay unknown. "+
			"Point RESIN_GEOIP_DB_URL at a real GeoLite2-Country database.", path)
	}
	s.mu.Lock()
	old := s.reader
	s.reader = newReader
	s.mu.Unlock()
	// Safe to close old: all RLock holders on old have released.
	if old != nil {
		old.Close()
	}
	return nil
}

// VerifySHA256 checks that the file at path has the expected SHA256 hash.
func VerifySHA256(path, expectedHex string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	got := sha256.Sum256(data)
	gotHex := hex.EncodeToString(got[:])
	if gotHex != expectedHex {
		return fmt.Errorf("geoip: sha256 mismatch: got %s, want %s", gotHex, expectedHex)
	}
	return nil
}

// LastUpdated returns the modification time of the database file.
func (s *Service) LastUpdated() time.Time {
	dbPath := filepath.Join(s.cacheDir, s.dbFilename)
	info, err := os.Stat(dbPath)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// NextScheduledUpdate returns the next cron-scheduled update time.
// Returns zero time if cron is not configured.
func (s *Service) NextScheduledUpdate() time.Time {
	if s.cron == nil {
		return time.Time{}
	}
	entry := s.cron.Entry(s.cronEntryID)
	return entry.Next
}

// parseSHA256Digest extracts hex hash from a "sha256:<hash>" formatted digest string.
func parseSHA256Digest(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.ToLower(s)
	const prefix = "sha256:"
	if !strings.HasPrefix(s, prefix) {
		return ""
	}
	hash := strings.TrimSpace(strings.TrimPrefix(s, prefix))
	if len(hash) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(hash); err != nil {
		return ""
	}
	return hash
}

// Package db provides SQLite persistence for scans, discovered devices, and topology links.
package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"netmap/internal/model"

	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a requested record does not exist in SQLite.
var ErrNotFound = errors.New("record not found")

// Store wraps SQLite persistence for scans, devices, and topology links.
type Store struct {
	db *sql.DB
}

// Open opens (or creates) a SQLite database at dsn and ensures the schema exists.
func Open(dsn string) (*Store, error) {
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite handles concurrent writers cleanly with a single pooled writer connection.
	conn.SetMaxOpenConns(1)

	if _, err := conn.Exec(`PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;`); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("configure pragmas: %w", err)
	}

	s := &Store{db: conn}
	if err := s.migrate(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	return s.db.Close()
}

// migrate creates the scans, devices, and links tables if they do not already exist.
func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS scans (
	id TEXT PRIMARY KEY,
	cidrs TEXT NOT NULL,
	status TEXT NOT NULL,
	snmp_enabled INTEGER NOT NULL DEFAULT 0,
	total_hosts INTEGER NOT NULL DEFAULT 0,
	scanned_hosts INTEGER NOT NULL DEFAULT 0,
	discovered_count INTEGER NOT NULL DEFAULT 0,
	error_message TEXT NOT NULL DEFAULT '',
	started_at TEXT NOT NULL,
	finished_at TEXT
);

CREATE TABLE IF NOT EXISTS devices (
	id TEXT PRIMARY KEY,
	ip TEXT NOT NULL UNIQUE,
	mac TEXT NOT NULL DEFAULT '',
	vendor TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	device_type TEXT NOT NULL DEFAULT 'unknown',
	status TEXT NOT NULL DEFAULT 'online',
	open_ports TEXT NOT NULL DEFAULT '[]',
	latency_ms REAL NOT NULL DEFAULT 0,
	snmp_enabled INTEGER NOT NULL DEFAULT 0,
	sys_name TEXT NOT NULL DEFAULT '',
	sys_descr TEXT NOT NULL DEFAULT '',
	sys_object_id TEXT NOT NULL DEFAULT '',
	interfaces TEXT NOT NULL DEFAULT '[]',
	neighbors TEXT NOT NULL DEFAULT '[]',
	last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS links (
	id TEXT PRIMARY KEY,
	source_id TEXT NOT NULL,
	target_id TEXT NOT NULL,
	source_port TEXT NOT NULL DEFAULT '',
	target_port TEXT NOT NULL DEFAULT '',
	link_type TEXT NOT NULL,
	FOREIGN KEY(source_id) REFERENCES devices(id) ON DELETE CASCADE,
	FOREIGN KEY(target_id) REFERENCES devices(id) ON DELETE CASCADE
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}
	return nil
}

// CreateScan inserts a new scan record.
func (s *Store) CreateScan(scan model.Scan) error {
	cidrsJSON, err := json.Marshal(scan.CIDRs)
	if err != nil {
		return err
	}
	var finished any
	if scan.FinishedAt != nil {
		finished = scan.FinishedAt.UTC().Format(time.RFC3339Nano)
	}
	_, err = s.db.Exec(`
		INSERT INTO scans (id, cidrs, status, snmp_enabled, total_hosts, scanned_hosts, discovered_count, error_message, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		scan.ID, string(cidrsJSON), scan.Status, boolToInt(scan.SNMPEnabled),
		scan.TotalHosts, scan.ScannedHosts, scan.DiscoveredCount, scan.ErrorMessage,
		scan.StartedAt.UTC().Format(time.RFC3339Nano), finished,
	)
	return err
}

// UpdateScan updates mutable progress/completion fields on an existing scan.
func (s *Store) UpdateScan(scan model.Scan) error {
	var finished any
	if scan.FinishedAt != nil {
		finished = scan.FinishedAt.UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.Exec(`
		UPDATE scans
		SET status = ?, total_hosts = ?, scanned_hosts = ?, discovered_count = ?, error_message = ?, finished_at = ?
		WHERE id = ?`,
		scan.Status, scan.TotalHosts, scan.ScannedHosts, scan.DiscoveredCount, scan.ErrorMessage, finished, scan.ID,
	)
	return err
}

// GetLatestScan returns the most recently started scan, or ErrNotFound if none exist.
func (s *Store) GetLatestScan() (model.Scan, error) {
	row := s.db.QueryRow(`
		SELECT id, cidrs, status, snmp_enabled, total_hosts, scanned_hosts, discovered_count, error_message, started_at, finished_at
		FROM scans
		ORDER BY started_at DESC
		LIMIT 1`)

	var (
		scan        model.Scan
		cidrsJSON   string
		snmpInt     int
		startedStr  string
		finishedStr sql.NullString
	)
	err := row.Scan(
		&scan.ID, &cidrsJSON, &scan.Status, &snmpInt,
		&scan.TotalHosts, &scan.ScannedHosts, &scan.DiscoveredCount,
		&scan.ErrorMessage, &startedStr, &finishedStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Scan{}, ErrNotFound
	}
	if err != nil {
		return model.Scan{}, err
	}
	_ = json.Unmarshal([]byte(cidrsJSON), &scan.CIDRs)
	scan.SNMPEnabled = snmpInt != 0
	scan.StartedAt, _ = time.Parse(time.RFC3339Nano, startedStr)
	if finishedStr.Valid && finishedStr.String != "" {
		if t, parseErr := time.Parse(time.RFC3339Nano, finishedStr.String); parseErr == nil {
			scan.FinishedAt = &t
		}
	}
	return scan, nil
}

// UpsertDevice inserts or updates a device keyed by IP (preserving its canonical ID on IP conflict).
func (s *Store) UpsertDevice(dev model.Device) (model.Device, error) {
	if dev.OpenPorts == nil {
		dev.OpenPorts = []int{}
	}
	if dev.Interfaces == nil {
		dev.Interfaces = []model.InterfaceInfo{}
	}
	if dev.Neighbors == nil {
		dev.Neighbors = []model.NeighborInfo{}
	}
	if dev.LastSeen.IsZero() {
		dev.LastSeen = time.Now().UTC()
	}

	portsJSON, err := json.Marshal(dev.OpenPorts)
	if err != nil {
		return dev, err
	}
	ifacesJSON, err := json.Marshal(dev.Interfaces)
	if err != nil {
		return dev, err
	}
	neighborsJSON, err := json.Marshal(dev.Neighbors)
	if err != nil {
		return dev, err
	}

	_, err = s.db.Exec(`
		INSERT INTO devices (
			id, ip, mac, vendor, hostname, device_type, status, open_ports,
			latency_ms, snmp_enabled, sys_name, sys_descr, sys_object_id,
			interfaces, neighbors, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET
			mac = CASE WHEN excluded.mac != '' THEN excluded.mac ELSE devices.mac END,
			vendor = CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE devices.vendor END,
			hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE devices.hostname END,
			device_type = excluded.device_type,
			status = excluded.status,
			open_ports = excluded.open_ports,
			latency_ms = excluded.latency_ms,
			snmp_enabled = CASE WHEN excluded.snmp_enabled = 1 THEN 1 ELSE devices.snmp_enabled END,
			sys_name = CASE WHEN excluded.sys_name != '' THEN excluded.sys_name ELSE devices.sys_name END,
			sys_descr = CASE WHEN excluded.sys_descr != '' THEN excluded.sys_descr ELSE devices.sys_descr END,
			sys_object_id = CASE WHEN excluded.sys_object_id != '' THEN excluded.sys_object_id ELSE devices.sys_object_id END,
			interfaces = CASE WHEN excluded.interfaces != '[]' THEN excluded.interfaces ELSE devices.interfaces END,
			neighbors = CASE WHEN excluded.neighbors != '[]' THEN excluded.neighbors ELSE devices.neighbors END,
			last_seen = excluded.last_seen`,
		dev.ID, dev.IP, dev.MAC, dev.Vendor, dev.Hostname, string(dev.DeviceType),
		string(dev.Status), string(portsJSON), dev.LatencyMs, boolToInt(dev.SNMPEnabled),
		dev.SysName, dev.SysDescr, dev.SysObjectID, string(ifacesJSON), string(neighborsJSON),
		dev.LastSeen.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return dev, err
	}
	return s.GetDeviceByIP(dev.IP)
}

// GetDevice returns a device by its ID, or ErrNotFound.
func (s *Store) GetDevice(id string) (model.Device, error) {
	row := s.db.QueryRow(`
		SELECT id, ip, mac, vendor, hostname, device_type, status, open_ports,
		       latency_ms, snmp_enabled, sys_name, sys_descr, sys_object_id,
		       interfaces, neighbors, last_seen
		FROM devices WHERE id = ?`, id)
	return scanDeviceRow(row)
}

// GetDeviceByIP returns a device by its IP address, or ErrNotFound.
func (s *Store) GetDeviceByIP(ip string) (model.Device, error) {
	row := s.db.QueryRow(`
		SELECT id, ip, mac, vendor, hostname, device_type, status, open_ports,
		       latency_ms, snmp_enabled, sys_name, sys_descr, sys_object_id,
		       interfaces, neighbors, last_seen
		FROM devices WHERE ip = ?`, ip)
	return scanDeviceRow(row)
}

// ListDevices returns all devices ordered by IP.
func (s *Store) ListDevices() ([]model.Device, error) {
	rows, err := s.db.Query(`
		SELECT id, ip, mac, vendor, hostname, device_type, status, open_ports,
		       latency_ms, snmp_enabled, sys_name, sys_descr, sys_object_id,
		       interfaces, neighbors, last_seen
		FROM devices
		ORDER BY ip ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	devices := make([]model.Device, 0)
	for rows.Next() {
		d, err := scanDeviceRow(rows)
		if err != nil {
			return nil, err
		}
		devices = append(devices, d)
	}
	return devices, rows.Err()
}

// ReplaceLinks atomically replaces all topology links in SQLite.
func (s *Store) ReplaceLinks(links []model.Link) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`DELETE FROM links`); err != nil {
		return err
	}
	stmt, err := tx.Prepare(`
		INSERT INTO links (id, source_id, target_id, source_port, target_port, link_type)
		VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, l := range links {
		if _, err := stmt.Exec(l.ID, l.SourceID, l.TargetID, l.SourcePort, l.TargetPort, string(l.LinkType)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListLinks returns all topology links.
func (s *Store) ListLinks() ([]model.Link, error) {
	rows, err := s.db.Query(`SELECT id, source_id, target_id, source_port, target_port, link_type FROM links ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	links := make([]model.Link, 0)
	for rows.Next() {
		var (
			l        model.Link
			linkType string
		)
		if err := rows.Scan(&l.ID, &l.SourceID, &l.TargetID, &l.SourcePort, &l.TargetPort, &linkType); err != nil {
			return nil, err
		}
		l.LinkType = model.LinkType(linkType)
		links = append(links, l)
	}
	return links, rows.Err()
}

// ListLinksForDevice returns all links where the device is either source or target.
func (s *Store) ListLinksForDevice(deviceID string) ([]model.Link, error) {
	rows, err := s.db.Query(`
		SELECT id, source_id, target_id, source_port, target_port, link_type
		FROM links
		WHERE source_id = ? OR target_id = ?
		ORDER BY id ASC`, deviceID, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	links := make([]model.Link, 0)
	for rows.Next() {
		var (
			l        model.Link
			linkType string
		)
		if err := rows.Scan(&l.ID, &l.SourceID, &l.TargetID, &l.SourcePort, &l.TargetPort, &linkType); err != nil {
			return nil, err
		}
		l.LinkType = model.LinkType(linkType)
		links = append(links, l)
	}
	return links, rows.Err()
}

// ClearTopology removes all links and devices (preserving scan history).
func (s *Store) ClearTopology() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM links`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM devices`); err != nil {
		return err
	}
	return tx.Commit()
}

// rowScanner abstracts *sql.Row and *sql.Rows for shared device row decoding.
type rowScanner interface {
	Scan(dest ...any) error
}

// scanDeviceRow decodes a database row and unmarshals JSON-encoded ports, interfaces, and neighbors.
func scanDeviceRow(r rowScanner) (model.Device, error) {
	var (
		dev           model.Device
		devType       string
		status        string
		portsJSON     string
		snmpInt       int
		ifacesJSON    string
		neighborsJSON string
		lastSeenStr   string
	)
	err := r.Scan(
		&dev.ID, &dev.IP, &dev.MAC, &dev.Vendor, &dev.Hostname, &devType, &status,
		&portsJSON, &dev.LatencyMs, &snmpInt, &dev.SysName, &dev.SysDescr, &dev.SysObjectID,
		&ifacesJSON, &neighborsJSON, &lastSeenStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Device{}, ErrNotFound
	}
	if err != nil {
		return model.Device{}, err
	}
	dev.DeviceType = model.DeviceType(devType)
	dev.Status = model.DeviceStatus(status)
	dev.SNMPEnabled = snmpInt != 0
	dev.OpenPorts = []int{}
	dev.Interfaces = []model.InterfaceInfo{}
	dev.Neighbors = []model.NeighborInfo{}
	_ = json.Unmarshal([]byte(portsJSON), &dev.OpenPorts)
	_ = json.Unmarshal([]byte(ifacesJSON), &dev.Interfaces)
	_ = json.Unmarshal([]byte(neighborsJSON), &dev.Neighbors)
	dev.LastSeen, _ = time.Parse(time.RFC3339Nano, lastSeenStr)
	return dev, nil
}

// boolToInt converts a Go boolean to a SQLite integer flag (1 or 0).
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

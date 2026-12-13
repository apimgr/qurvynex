package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/apimgr/shortner/src/security"
)

// Link is a shortened URL record, per IDEA.md "Data models": "Link: id,
// short_code (or custom slug), destination_url, created_at, expires_at,
// click_count."
type Link struct {
	ID             int64
	OwnerID        string
	ShortCode      string
	DestinationURL string
	CreatedAt      time.Time
	ExpiresAt      *time.Time
	ClickCount     int64
}

// IsExpired reports whether the link has an expiration set and it has
// passed, per IDEA.md "Business rules": "Expired links resolve with 410
// Gone instead of redirecting." Response-layer handling of 410 is out of
// scope here (AI.md PART 14) — this is the DB-layer predicate that layer
// depends on.
func (l *Link) IsExpired() bool {
	return l.ExpiresAt != nil && time.Now().After(*l.ExpiresAt)
}

// maxShortCodeAttempts bounds the collision-retry loop in
// CreateLinkAutoCode; with a 36^6 keyspace, collisions remain uncommon at
// high volume.
const maxShortCodeAttempts = 10

// CreateLinkAutoCode inserts a new link with a freshly generated 6-char
// short code, retrying on a uniqueness collision, per IDEA.md "Business
// rules" ("Short codes: 6-char lowercase alphanumeric, auto-generated
// (36^6 keyspace)"). Query has a 10s timeout per AI.md PART 10 "Query
// Timeouts" (INSERT tier).
func CreateLinkAutoCode(ctx context.Context, sqlDB Handle, destinationURL string, expiresAt *time.Time) (*Link, error) {
	ownerID, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		return nil, err
	}
	return CreateLinkAutoCodeOwned(ctx, sqlDB, ownerID, destinationURL, expiresAt)
}

func CreateLinkAutoCodeOwned(ctx context.Context, sqlDB Handle, ownerID, destinationURL string, expiresAt *time.Time) (*Link, error) {
	for attempt := 0; attempt < maxShortCodeAttempts; attempt++ {
		code, err := security.GenerateShortCode()
		if err != nil {
			return nil, err
		}
		exists, err := shortCodeExistsIgnoringCase(ctx, sqlDB, code)
		if err != nil {
			return nil, err
		}
		if exists {
			continue
		}
		link, err := insertLink(ctx, sqlDB, ownerID, code, destinationURL, expiresAt)
		if err == nil {
			return link, nil
		}
		if isUniqueConstraintError(err) {
			continue
		}
		return nil, err
	}
	return nil, fmt.Errorf("db: create link: exhausted %d short-code attempts", maxShortCodeAttempts)
}

// CreateLinkCustomSlug inserts a new link with an operator/user-supplied
// slug. Format and reserved-name validation is the caller's
// responsibility (see security.ValidateSlugFormat / IsReservedSlug) —
// this function only enforces the DB-level uniqueness constraint.
func CreateLinkCustomSlug(ctx context.Context, sqlDB Handle, slug, destinationURL string, expiresAt *time.Time) (*Link, error) {
	ownerID, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		return nil, err
	}
	return CreateLinkCustomSlugOwned(ctx, sqlDB, ownerID, slug, destinationURL, expiresAt)
}

func CreateLinkCustomSlugOwned(ctx context.Context, sqlDB Handle, ownerID, slug, destinationURL string, expiresAt *time.Time) (*Link, error) {
	slug = strings.ToLower(slug)
	exists, err := shortCodeExistsIgnoringCase(ctx, sqlDB, slug)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, fmt.Errorf("db: create link: %w", ErrSlugTaken)
	}
	link, err := insertLink(ctx, sqlDB, ownerID, slug, destinationURL, expiresAt)
	if err != nil {
		if isUniqueConstraintError(err) {
			return nil, fmt.Errorf("db: create link: %w", ErrSlugTaken)
		}
		return nil, err
	}
	return link, nil
}

// ErrSlugTaken is returned when a custom slug collides with an existing
// link's short_code.
var ErrSlugTaken = fmt.Errorf("slug already in use")

func shortCodeExistsIgnoringCase(ctx context.Context, sqlDB Handle, code string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var count int
	if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM links WHERE LOWER(short_code) = LOWER(?)`, code).Scan(&count); err != nil {
		return false, fmt.Errorf("db: check short code: %w", HandleQueryError(err))
	}
	return count != 0, nil
}

func insertLink(ctx context.Context, sqlDB Handle, ownerID, code, destinationURL string, expiresAt *time.Time) (*Link, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var expires sql.NullInt64
	if expiresAt != nil {
		expires = sql.NullInt64{Int64: expiresAt.Unix(), Valid: true}
	}

	res, err := sqlDB.ExecContext(ctx,
		`INSERT INTO links (short_code, destination_url, expires_at, owner_id) VALUES (?, ?, ?, ?)`,
		code, destinationURL, expires, ownerID)
	if err != nil {
		return nil, HandleQueryError(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("db: create link: %w", err)
	}

	return GetLinkByID(ctx, sqlDB, id)
}

// GetLinkByShortCode looks up a link by its short_code/slug. Returns
// ErrNotFound if no such link exists.
func GetLinkByShortCode(ctx context.Context, sqlDB Handle, code string) (*Link, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	row := sqlDB.QueryRowContext(ctx,
		`SELECT id, short_code, destination_url, created_at, expires_at, click_count, owner_id
		 FROM links WHERE short_code = ?`, code)
	link, err := scanLink(row)
	if !errors.Is(err, ErrNotFound) {
		return link, err
	}

	rows, err := sqlDB.QueryContext(ctx,
		`SELECT id, short_code, destination_url, created_at, expires_at, click_count, owner_id
		 FROM links WHERE LOWER(short_code) = LOWER(?) LIMIT 2`, code)
	if err != nil {
		return nil, HandleQueryError(err)
	}
	defer func() { _ = rows.Close() }()

	var match *Link
	for rows.Next() {
		current, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		if match != nil {
			return nil, ErrNotFound
		}
		match = current
	}
	if err := rows.Err(); err != nil {
		return nil, HandleQueryError(err)
	}
	if match == nil {
		return nil, ErrNotFound
	}
	return match, nil
}

// GetLinkByID looks up a link by its internal primary key. Returns
// ErrNotFound if no such link exists.
func GetLinkByID(ctx context.Context, sqlDB Handle, id int64) (*Link, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	row := sqlDB.QueryRowContext(ctx,
		`SELECT id, short_code, destination_url, created_at, expires_at, click_count, owner_id
		 FROM links WHERE id = ?`, id)
	return scanLink(row)
}

func scanLink(row interface{ Scan(...any) error }) (*Link, error) {
	var l Link
	var createdAt int64
	var expiresAt sql.NullInt64

	if err := row.Scan(&l.ID, &l.ShortCode, &l.DestinationURL, &createdAt, &expiresAt, &l.ClickCount, &l.OwnerID); err != nil {
		return nil, HandleQueryError(err)
	}

	l.CreatedAt = time.Unix(createdAt, 0).UTC()
	if expiresAt.Valid {
		t := time.Unix(expiresAt.Int64, 0).UTC()
		l.ExpiresAt = &t
	}
	return &l, nil
}

// UpdateLinkDestination updates a link's destination URL and/or
// expiration, per IDEA.md "Endpoints": "Update destination URL,
// expiration (owner token or operator token required)." Auth enforcement
// is the caller's responsibility (AI.md PART 14); this is the DB-layer
// mutation only. Pass expiresAt == nil with clearExpiry == true to clear
// an existing expiration.
func UpdateLinkDestination(ctx context.Context, sqlDB Handle, id int64, destinationURL string, expiresAt *time.Time, clearExpiry bool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var expires sql.NullInt64
	if expiresAt != nil {
		expires = sql.NullInt64{Int64: expiresAt.Unix(), Valid: true}
	} else if !clearExpiry {
		// Caller did not supply a new expiration and did not ask to
		// clear it — leave the existing value untouched via COALESCE.
		res, err := sqlDB.ExecContext(ctx,
			`UPDATE links SET destination_url = ? WHERE id = ?`, destinationURL, id)
		return checkRowsAffected(res, err)
	}

	res, err := sqlDB.ExecContext(ctx,
		`UPDATE links SET destination_url = ?, expires_at = ? WHERE id = ?`,
		destinationURL, expires, id)
	return checkRowsAffected(res, err)
}

// DeleteLink removes a link together with everything that references it,
// in a single transaction: its clicks (clicks.link_id is a NOT NULL
// foreign key into links(id) and the connection runs with
// PRAGMA foreign_keys(1), so the link row cannot be removed while any
// click survives) and any API token scoped to it (an owner token whose
// resource no longer exists must not stay valid).
func DeleteLink(ctx context.Context, sqlDB Handle, id int64) error {
	return WithTransaction(ctx, sqlDB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM clicks WHERE link_id = ?`, id); err != nil {
			return HandleQueryError(err)
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM links WHERE id = ?`, id)
		return checkRowsAffected(res, err)
	})
}

// IncrementClickCount atomically increments a link's click_count.
func IncrementClickCount(ctx context.Context, sqlDB Handle, id int64) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := sqlDB.ExecContext(ctx, `UPDATE links SET click_count = click_count + 1 WHERE id = ?`, id)
	if err != nil {
		return HandleQueryError(err)
	}
	return nil
}

// ListLinks returns a page of links ordered newest-first, together with the
// total row count, per AI.md PART 14 "Pagination" (default 250 items) and
// IDEA.md "Endpoints": "List all created links (public, paginated)." limit
// and offset are the caller's responsibility to validate/clamp.
func ListLinks(ctx context.Context, sqlDB Handle, limit, offset int) (links []Link, total int64, resultErr error) {
	return ListLinksExcludingIDs(ctx, sqlDB, limit, offset, nil)
}

// ListLinksExcludingIDs returns the public page and count after excluding
// operator-restricted immutable link IDs.
func ListLinksExcludingIDs(ctx context.Context, sqlDB Handle, limit, offset int, excluded []int64) (links []Link, total int64, resultErr error) {
	return ListLinksFilteredExcludingIDs(ctx, sqlDB, limit, offset, excluded, "", "", "newest")
}

// ListLinksFilteredExcludingIDs returns a public filtered page and its total,
// using only link fields and the existing expiration state.
func ListLinksFilteredExcludingIDs(ctx context.Context, sqlDB Handle, limit, offset int, excluded []int64, query, expiry, sortBy string) (links []Link, total int64, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conditions := make([]string, 0, 3)
	args := make([]any, 0, len(excluded)+5)
	if len(excluded) > 0 {
		marks := make([]string, len(excluded))
		for index, id := range excluded {
			marks[index] = "?"
			args = append(args, id)
		}
		conditions = append(conditions, "id NOT IN ("+strings.Join(marks, ",")+")")
	}
	if query != "" {
		conditions = append(conditions, "(instr(lower(short_code), lower(?)) > 0 OR instr(lower(destination_url), lower(?)) > 0)")
		args = append(args, query, query)
	}
	now := time.Now().UTC().Unix()
	switch expiry {
	case "active":
		conditions = append(conditions, "(expires_at IS NULL OR expires_at > ?)")
		args = append(args, now)
	case "expired":
		conditions = append(conditions, "(expires_at IS NOT NULL AND expires_at <= ?)")
		args = append(args, now)
	case "never":
		conditions = append(conditions, "expires_at IS NULL")
	}
	where := ""
	if len(conditions) > 0 {
		where = " WHERE " + strings.Join(conditions, " AND ")
	}
	orderBy := "created_at DESC, id DESC"
	switch sortBy {
	case "oldest":
		orderBy = "created_at ASC, id ASC"
	case "clicks":
		orderBy = "click_count DESC, created_at DESC, id DESC"
	case "slug":
		orderBy = "short_code ASC, id ASC"
	}

	if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM links`+where, args...).Scan(&total); err != nil {
		return nil, 0, HandleQueryError(err)
	}

	args = append(args, limit, offset)
	rows, err := sqlDB.QueryContext(ctx,
		`SELECT id, short_code, destination_url, created_at, expires_at, click_count, owner_id
		 FROM links`+where+` ORDER BY `+orderBy+` LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, HandleQueryError(err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			links = nil
			total = 0
			resultErr = HandleQueryError(errors.Join(resultErr, err))
		}
	}()

	links = make([]Link, 0, limit)
	for rows.Next() {
		var l Link
		var createdAt int64
		var expiresAt sql.NullInt64
		if err := rows.Scan(&l.ID, &l.ShortCode, &l.DestinationURL, &createdAt, &expiresAt, &l.ClickCount, &l.OwnerID); err != nil {
			return nil, 0, HandleQueryError(err)
		}
		l.CreatedAt = time.Unix(createdAt, 0).UTC()
		if expiresAt.Valid {
			t := time.Unix(expiresAt.Int64, 0).UTC()
			l.ExpiresAt = &t
		}
		links = append(links, l)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, HandleQueryError(err)
	}
	return links, total, nil
}

func checkRowsAffected(res sql.Result, err error) error {
	if err != nil {
		return HandleQueryError(err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("db: rows affected: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

// isUniqueConstraintError reports whether err is a SQLite UNIQUE
// constraint violation.
func isUniqueConstraintError(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}

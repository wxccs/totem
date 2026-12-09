// Package listrow holds the UI-independent state machine for the
// authenticator list: code visibility timing, per-authenticator locks,
// HOTP counters, search filtering and type grouping.
package listrow

import (
	"sort"
	"strings"
	"time"

	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/vault"
)

// ShowDuration is how long a manually shown code (and an unlocked locked
// authenticator) stays visible.
const ShowDuration = 10 * time.Second

// ViewMode selects the flat or grouped presentation.
type ViewMode int

const (
	// ViewFlat lists every authenticator in one list.
	ViewFlat ViewMode = iota
	// ViewGrouped shows one collapsible section per type.
	ViewGrouped
)

// TypeOrder is the fixed group order from the UI specification.
var TypeOrder = []secret.Type{
	secret.TypeTOTP,
	secret.TypeHOTP,
	secret.TypeSteam,
	secret.TypeBattleNet,
	secret.TypeTrion,
}

// Group is one type section in grouped mode.
type Group struct {
	Type  secret.Type
	Items []*vault.Authenticator
}

// Model is the pure list state. It never builds UI elements and is safe to
// unit test with a fake clock.
type Model struct {
	items         []*vault.Authenticator
	mode          ViewMode
	collapsed     map[secret.Type]bool
	query         string
	shownUntil    map[string]time.Time
	unlockedUntil map[string]time.Time
}

// New creates a model over the given authenticators.
func New(items []*vault.Authenticator, mode ViewMode, collapsed map[secret.Type]bool) *Model {
	model := &Model{
		items:         append([]*vault.Authenticator(nil), items...),
		mode:          mode,
		collapsed:     map[secret.Type]bool{},
		shownUntil:    map[string]time.Time{},
		unlockedUntil: map[string]time.Time{},
	}
	for typ, value := range collapsed {
		model.collapsed[typ] = value
	}
	return model
}

// SetItems replaces the authenticator list while keeping transient state.
func (m *Model) SetItems(items []*vault.Authenticator) {
	m.items = append([]*vault.Authenticator(nil), items...)
}

// Items returns the current authenticator list.
func (m *Model) Items() []*vault.Authenticator {
	return m.items
}

// Mode returns the current view mode.
func (m *Model) Mode() ViewMode {
	return m.mode
}

// SetMode switches the view mode.
func (m *Model) SetMode(mode ViewMode) {
	m.mode = mode
}

// Query returns the current search query.
func (m *Model) Query() string {
	return m.query
}

// SetQuery replaces the search query.
func (m *Model) SetQuery(query string) {
	m.query = query
}

// ClearSearch drops the search query.
func (m *Model) ClearSearch() {
	m.query = ""
}

// SearchActive reports whether a non-empty query is filtering the list.
func (m *Model) SearchActive() bool {
	return strings.TrimSpace(m.query) != ""
}

// Collapsed reports the collapse state of a type.
func (m *Model) IsCollapsed(typ secret.Type) bool {
	return m.collapsed[typ]
}

// ToggleCollapsed flips a type section's collapse state.
func (m *Model) ToggleCollapsed(typ secret.Type) {
	m.collapsed[typ] = !m.collapsed[typ]
}

// SetCollapsed sets a type section's collapse state.
func (m *Model) SetCollapsed(typ secret.Type, collapsed bool) {
	m.collapsed[typ] = collapsed
}

// CollapsedTypes returns the collapsed types, for persisting to settings.
func (m *Model) CollapsedTypes() []secret.Type {
	types := make([]secret.Type, 0, len(m.collapsed))
	for typ, value := range m.collapsed {
		if value {
			types = append(types, typ)
		}
	}
	sort.Slice(types, func(i, j int) bool { return typeRank(types[i]) < typeRank(types[j]) })
	return types
}

// Matches reports whether an authenticator matches the search query by
// name, issuer or localized type label.
func (m *Model) Matches(auth *vault.Authenticator) bool {
	query := strings.ToLower(strings.TrimSpace(m.query))
	if query == "" {
		return true
	}
	if strings.Contains(strings.ToLower(auth.Name), query) {
		return true
	}
	if strings.Contains(strings.ToLower(auth.Issuer), query) {
		return true
	}
	label := strings.ToLower(i18n.T("type." + string(auth.Type)))
	return strings.Contains(label, query)
}

// Visible returns the rows to show in flat mode or while searching.
func (m *Model) Visible() []*vault.Authenticator {
	var visible []*vault.Authenticator
	for _, auth := range m.items {
		if m.Matches(auth) {
			visible = append(visible, auth)
		}
	}
	sortItems(visible)
	return visible
}

// Groups returns the type sections present in the list, in fixed order.
// Collapse state is reported separately so the UI can render headers.
func (m *Model) Groups() []Group {
	grouped := map[secret.Type][]*vault.Authenticator{}
	for _, auth := range m.items {
		grouped[auth.Type] = append(grouped[auth.Type], auth)
	}

	groups := make([]Group, 0, len(TypeOrder))
	for _, typ := range TypeOrder {
		items := grouped[typ]
		if len(items) == 0 {
			continue
		}
		sortItems(items)
		groups = append(groups, Group{Type: typ, Items: items})
	}
	return groups
}

// ShowCode reveals an authenticator's code for ShowDuration. HOTP
// counters advance once per reveal, matching WinAuth's consumption rule.
func (m *Model) ShowCode(auth *vault.Authenticator, now time.Time) {
	if auth == nil {
		return
	}
	if auth.Type == secret.TypeHOTP {
		auth.Counter++
	}
	m.shownUntil[auth.ID] = now.Add(ShowDuration)
	if auth.Locked {
		m.unlockedUntil[auth.ID] = now.Add(ShowDuration)
	}
}

// MarkUnlocked opens the display window of a locked authenticator after a
// successful password check.
func (m *Model) MarkUnlocked(auth *vault.Authenticator, now time.Time) {
	if auth == nil {
		return
	}
	m.shownUntil[auth.ID] = now.Add(ShowDuration)
	m.unlockedUntil[auth.ID] = now.Add(ShowDuration)
}

// CodeVisible reports whether a code may be shown at the given time.
func (m *Model) CodeVisible(auth *vault.Authenticator, now time.Time) bool {
	if auth == nil {
		return false
	}
	if auth.Locked {
		until, ok := m.unlockedUntil[auth.ID]
		return ok && now.Before(until)
	}
	if auth.AutoRefresh {
		return true
	}
	until, ok := m.shownUntil[auth.ID]
	return ok && now.Before(until)
}

// Unlocked reports whether a locked authenticator's unlock window is still
// open.
func (m *Model) Unlocked(auth *vault.Authenticator, now time.Time) bool {
	if auth == nil {
		return false
	}
	until, ok := m.unlockedUntil[auth.ID]
	return ok && now.Before(until)
}

// Expire clears elapsed show and unlock windows. It returns the
// authenticators whose unlock window closed and therefore must be re-locked
// by the caller.
func (m *Model) Expire(now time.Time) []*vault.Authenticator {
	var relocked []*vault.Authenticator
	for id, until := range m.unlockedUntil {
		if now.Before(until) {
			continue
		}
		delete(m.unlockedUntil, id)
		if auth := m.find(id); auth != nil {
			relocked = append(relocked, auth)
		}
	}
	for id, until := range m.shownUntil {
		if !now.Before(until) {
			delete(m.shownUntil, id)
		}
	}
	return relocked
}

// Remaining returns the fraction of the current period still remaining, for
// the circular countdown. HOTP rows have no countdown.
func (m *Model) Remaining(auth *vault.Authenticator, now time.Time) float32 {
	if auth == nil || auth.Type == secret.TypeHOTP {
		return 0
	}
	period := auth.Period
	if period <= 0 {
		period = 30
	}
	periodMs := int64(period) * 1000
	elapsed := now.UnixMilli() % periodMs
	if elapsed < 0 {
		elapsed += periodMs
	}
	return 1 - float32(elapsed)/float32(periodMs)
}

// SplitMatch splits text around the first case-insensitive occurrence of
// the search query, for highlighting. When there is no match it returns the
// whole text as the trailing part.
func (m *Model) SplitMatch(text string) (before, match, after string, ok bool) {
	query := strings.TrimSpace(m.query)
	if query == "" {
		return "", "", text, false
	}
	index := strings.Index(strings.ToLower(text), strings.ToLower(query))
	if index < 0 {
		return "", "", text, false
	}
	end := index + len(query)
	return text[:index], text[index:end], text[end:], true
}

// find returns an authenticator by ID.
func (m *Model) find(id string) *vault.Authenticator {
	for _, auth := range m.items {
		if auth.ID == id {
			return auth
		}
	}
	return nil
}

// typeRank returns the display position of a type.
func typeRank(typ secret.Type) int {
	for index, candidate := range TypeOrder {
		if candidate == typ {
			return index
		}
	}
	return len(TypeOrder)
}

// sortItems orders rows by their persisted order, then by name.
func sortItems(items []*vault.Authenticator) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Order != items[j].Order {
			return items[i].Order < items[j].Order
		}
		return items[i].Name < items[j].Name
	})
}

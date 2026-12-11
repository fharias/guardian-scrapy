package reputation

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
)

// StoreRedis es el store de reputación que viene con Guardian.
const StoreRedis = "redis"

// Lookup es lo único que el resto de Guardian necesita saber de un store de
// reputación: si un JA4 tiene mala reputación en una app. *Reader (Valkey) ya
// lo cumple; otro store puede cumplirlo sin tocar el middleware.
//
// Contrato: ante un error devuelve false y el error (fail-open); quien llama
// registra el error y sigue.
type Lookup interface {
	Bad(ctx context.Context, app, ja4 string) (bad bool, count int64, err error)
}

// LookupDeps es lo que recibe una fábrica de Lookup al construirse.
type LookupDeps struct {
	Config Config
	Logger *slog.Logger
}

// LookupFactory construye un Lookup. Se registra con RegisterLookup.
type LookupFactory func(LookupDeps) (Lookup, error)

var (
	lookupMu sync.RWMutex
	lookups  = map[string]LookupFactory{}
)

// RegisterLookup registra un store de reputación por nombre (el valor de
// reputation.store en el YAML). Se llama desde init(), igual que database/sql.
// Entra en pánico si el nombre está vacío, repetido o es "redis".
func RegisterLookup(name string, f LookupFactory) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || f == nil {
		panic("reputation: RegisterLookup con nombre vacío o fábrica nil")
	}
	if name == StoreRedis {
		panic(`reputation: "redis" está reservado para el store incluido`)
	}
	lookupMu.Lock()
	defer lookupMu.Unlock()
	if _, dup := lookups[name]; dup {
		panic("reputation: store registrado dos veces: " + name)
	}
	lookups[name] = f
}

// NewLookup construye el store registrado con ese nombre.
func NewLookup(name string, deps LookupDeps) (Lookup, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	lookupMu.RLock()
	f, ok := lookups[name]
	lookupMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("reputation.store %q no está registrado (disponibles: %s)", name, strings.Join(LookupNames(), ", "))
	}
	return f(deps)
}

// LookupNames lista los stores disponibles, "redis" incluido.
func LookupNames() []string {
	lookupMu.RLock()
	defer lookupMu.RUnlock()
	names := []string{StoreRedis}
	for n := range lookups {
		names = append(names, n)
	}
	sort.Strings(names[1:])
	return names
}

// KnownStore dice si Validate debe aceptar ese valor de reputation.store.
func KnownStore(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || name == StoreRedis {
		return true
	}
	lookupMu.RLock()
	defer lookupMu.RUnlock()
	_, ok := lookups[name]
	return ok
}

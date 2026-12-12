package configsource

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
)

// SourceFactory construye una Source a partir de lo que va DESPUÉS de
// "esquema://" en el flag -config. Ej. con -config s3://bucket/guardian.yml
// la fábrica del esquema "s3" recibe "bucket/guardian.yml".
type SourceFactory func(location string, poll time.Duration, log *slog.Logger) (Source, error)

var (
	srcMu   sync.RWMutex
	schemes = map[string]SourceFactory{}
)

// RegisterSource registra un esquema de fuente de configuración (s3, ssm,
// appconfig...). "file" está reservado: es el archivo de siempre. Se llama
// desde init(); entra en pánico si el esquema está vacío, repetido o reservado.
func RegisterSource(scheme string, f SourceFactory) {
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if scheme == "" || f == nil {
		panic("configsource: RegisterSource con esquema vacío o fábrica nil")
	}
	if scheme == "file" {
		panic(`configsource: "file" está reservado`)
	}
	srcMu.Lock()
	defer srcMu.Unlock()
	if _, dup := schemes[scheme]; dup {
		panic("configsource: esquema registrado dos veces: " + scheme)
	}
	schemes[scheme] = f
}

// Open elige la Source según el valor de -config. Sin "esquema://" (o con
// "file://") es un archivo; con un esquema registrado, su fábrica.
func Open(location string, poll time.Duration, log *slog.Logger) (Source, error) {
	scheme, rest, found := strings.Cut(location, "://")
	if !found || strings.EqualFold(scheme, "file") {
		if found {
			location = rest
		}
		return NewFileSource(location, poll, log), nil
	}
	srcMu.RLock()
	f, ok := schemes[strings.ToLower(scheme)]
	srcMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("-config %q: el esquema %q no está registrado (disponibles: %s)", location, scheme, strings.Join(Schemes(), ", "))
	}
	return f(rest, poll, log)
}

// Schemes lista los esquemas disponibles, "file" incluido.
func Schemes() []string {
	srcMu.RLock()
	defer srcMu.RUnlock()
	out := []string{"file"}
	extra := make([]string, 0, len(schemes))
	for s := range schemes {
		extra = append(extra, s)
	}
	sort.Strings(extra)
	return append(out, extra...)
}

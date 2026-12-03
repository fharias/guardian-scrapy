package events

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// SinkDeps es lo que recibe una fábrica de Sink al construirse. Va en un struct
// y no como parámetros sueltos: agregar un campo mañana no rompe a los plugins
// que ya existen.
type SinkDeps struct {
	Config     Config // ya con defaults
	Logger     *slog.Logger
	Registerer prometheus.Registerer
}

// SinkFactory construye un Sink. Se registra con RegisterSink.
type SinkFactory func(ctx context.Context, d SinkDeps) (Sink, error)

// builtin son los nombres que trae Guardian: nadie puede registrarlos de nuevo.
var builtin = map[string]bool{SinkLog: true, SinkNone: true, SinkSQS: true, SinkKinesis: true, SinkKafka: true}

var (
	sinkMu sync.RWMutex
	sinks  = map[string]SinkFactory{}
)

// RegisterSink registra un destino por nombre (el valor de events.sink).
// Se llama desde init(), igual que database/sql.Register. Entra en pánico si el
// nombre está vacío, repetido o es uno de los incluidos: un error de cableado
// debe fallar al arrancar, no en producción.
func RegisterSink(name string, f SinkFactory) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || f == nil {
		panic("events: RegisterSink con nombre vacío o fábrica nil")
	}
	if builtin[name] {
		panic("events: el nombre de sink está reservado: " + name)
	}
	sinkMu.Lock()
	defer sinkMu.Unlock()
	if _, dup := sinks[name]; dup {
		panic("events: sink registrado dos veces: " + name)
	}
	sinks[name] = f
}

func lookupSink(name string) (SinkFactory, bool) {
	sinkMu.RLock()
	defer sinkMu.RUnlock()
	f, ok := sinks[strings.ToLower(strings.TrimSpace(name))]
	return f, ok
}

// SinkNames lista todos los destinos disponibles (incluidos + registrados).
func SinkNames() []string {
	names := []string{SinkLog, SinkNone, SinkSQS, SinkKinesis, SinkKafka}
	sinkMu.RLock()
	defer sinkMu.RUnlock()
	extra := make([]string, 0, len(sinks))
	for n := range sinks {
		extra = append(extra, n)
	}
	sort.Strings(extra)
	return append(names, extra...)
}

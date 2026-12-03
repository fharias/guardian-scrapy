package events

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"
)

// SinkDeps es lo que recibe una fábrica de Sink al construirse. Va en un struct
// y no como parámetros sueltos: agregar un campo mañana no rompe a los plugins
// que ya existen.
type SinkDeps struct {
	Config     Config // ya con defaults
	Logger     *slog.Logger
	Registerer prometheus.Registerer
}

// DecodeOptions copia events.options del YAML en dst (un puntero a un struct
// con tags yaml). Así cada sink registrado define SU propia config sin tocar
// el struct Config público:
//
//	events:
//	  sink: eventbridge
//	  options:
//	    bus_name: guardian-prod
func (d SinkDeps) DecodeOptions(dst any) error {
	raw, err := yaml.Marshal(d.Config.Options)
	if err != nil {
		return fmt.Errorf("events.options: %w", err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true) // una llave mal escrita es un error, no un silencio
	if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("events.options: %w", err)
	}
	return nil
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

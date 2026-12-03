package events

import (
	"context"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type fakeSink struct{ got []Event }

func (f *fakeSink) Emit(_ context.Context, ev Event) error { f.got = append(f.got, ev); return nil }
func (f *fakeSink) Close(context.Context) error            { return nil }

func TestRegisterSinkYNewSink(t *testing.T) {
	fs := &fakeSink{}
	RegisterSink("fake-test", func(context.Context, SinkDeps) (Sink, error) { return fs, nil })

	var cfg Config
	if err := yaml.Unmarshal([]byte("enabled: true\nsink: Fake-Test\n"), &cfg); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("un sink registrado debe validar: %v", err)
	}
	s, err := NewSink(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s != Sink(fs) {
		t.Fatalf("NewSink devolvió %v, esperaba el fake", s)
	}
}

func TestSinkDesconocidoListaLasOpciones(t *testing.T) {
	cfg := Config{Enabled: true, Sink: "no-existe"}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "kafka") {
		t.Fatalf("Validate = %v", err)
	}
	if _, err := NewSink(cfg, nil, nil); err == nil {
		t.Fatal("NewSink debía fallar")
	}
}

func TestRegisterSinkPanics(t *testing.T) {
	f := func(context.Context, SinkDeps) (Sink, error) { return nil, nil }
	for name, fn := range map[string]func(){
		"reservado": func() { RegisterSink("sqs", f) },
		"vacío":     func() { RegisterSink(" ", f) },
		"nil":       func() { RegisterSink("x-nil", nil) },
		"duplicado": func() { RegisterSink("dup-test", f); RegisterSink("dup-test", f) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: esperaba pánico", name)
				}
			}()
			fn()
		}()
	}
}

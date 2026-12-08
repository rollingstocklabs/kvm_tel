// kvm_tel-ebpf counts bounded exit categories from the KVM exit tracepoint.
// It is an independent, optional companion to the kvm_tel kernel module.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func run() error {
	listen := flag.String("web.listen-address", "127.0.0.1:9412", "HTTP listen address")
	format := flag.String("trace-format", "/sys/kernel/tracing/events/kvm/kvm_exit/format", "KVM tracepoint format")
	flag.Parse()
	if runtime.GOARCH != "amd64" {
		return errors.New("KVM exit categorization supports x86_64 only")
	}
	f, err := os.Open(*format)
	if err != nil {
		return fmt.Errorf("open tracepoint format: %w", err)
	}
	defer f.Close()
	reason, isa, err := traceOffsets(f)
	if err != nil {
		return err
	}
	counts, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.PerCPUArray,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: uint32(len(categories)),
	})
	if err != nil {
		return fmt.Errorf("create BPF map: %w", err)
	}
	defer counts.Close()
	program, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         "kvm_tel_exit",
		Type:         ebpf.TracePoint,
		License:      "GPL",
		Instructions: categoryInstructions(reason, isa, counts.FD()),
	})
	if err != nil {
		return fmt.Errorf("load BPF program: %w", err)
	}
	defer program.Close()
	attachment, err := link.Tracepoint("kvm", "kvm_exit", program, nil)
	if err != nil {
		return fmt.Errorf("attach KVM tracepoint: %w", err)
	}
	defer attachment.Close()
	registry := prometheus.NewRegistry()
	registry.MustRegister(newExitCollector(counts))
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{MaxRequestsInFlight: 4}))
	// Match the main exporter's limits so a slow client cannot hold connections.
	server := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("KVM eBPF exit collector listening on %s", *listen)
	return server.ListenAndServe()
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

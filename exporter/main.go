package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/common/expfmt"
)

func main() {
	listen := flag.String("web.listen-address", "127.0.0.1:9411", "HTTP listen address")
	snapshot := flag.Bool("snapshot", false, "Print one collection in Prometheus text format to stdout and exit, without Go runtime metrics or an HTTP listener")
	modulePath := flag.String("proc.path", "/proc/kvm_tel", "Companion module snapshot")
	moduleEnabled := flag.Bool("module.enabled", true, "Collect companion module counters")
	debugPath := flag.String("debugfs.path", "/sys/kernel/debug/kvm", "KVM debugfs root")
	debugEnabled := flag.Bool("debugfs.enabled", true, "Collect KVM debugfs snapshots")
	perVMEnabled := flag.Bool("debugfs.per-vm", false, "Also export allowlisted statistics for each live VM, labeled by KVM's <pid>-<fd> directory name")
	perVMLimit := flag.Int("debugfs.per-vm.max", 32, "Maximum VMs exported per scrape when --debugfs.per-vm is set")
	nestingEnabled := flag.Bool("nesting.enabled", false, "Collect live KVM backend nesting parameters")
	memoryEnabled := flag.Bool("memory.enabled", false, "Collect host KSM, EDAC and hardware-poison context")
	mptcpEnabled := flag.Bool("mptcp.enabled", false, "Collect MPTCP context in the exporter's network namespace")
	procRoot := flag.String("proc.root", "/proc", "Proc root for optional context collectors")
	sysRoot := flag.String("sys.root", "/sys", "Sysfs root for optional context collectors")
	flag.Parse()

	if *perVMEnabled && (!*debugEnabled || *perVMLimit < 1) {
		log.Fatal("--debugfs.per-vm requires --debugfs.enabled and --debugfs.per-vm.max of at least 1")
	}

	// Each source owns its metrics and health. Disabled collectors emit nothing.
	registry := prometheus.NewRegistry()
	if *moduleEnabled {
		registry.MustRegister(newModuleCollector(*modulePath))
	}
	if *debugEnabled {
		collector := newDebugfsCollector(*debugPath)
		if *perVMEnabled {
			collector = collector.withPerVM(*perVMLimit)
		}
		registry.MustRegister(collector)
	}
	if *nestingEnabled {
		registry.MustRegister(newNestingCollector(*sysRoot))
	}
	if *memoryEnabled {
		registry.MustRegister(newMemoryCollector(*procRoot, *sysRoot))
	}
	if *mptcpEnabled {
		registry.MustRegister(newMPTCPCollector(*procRoot))
	}

	if *snapshot {
		// Lab runs are often shorter than a scrape interval. A before/after
		// pair of these snapshots brackets exactly the run being studied.
		if err := writeSnapshot(os.Stdout, registry); err != nil {
			log.Fatal(err)
		}
		return
	}

	registry.MustRegister(prometheus.NewGoCollector(), prometheus.NewProcessCollector(prometheus.ProcessCollectorOpts{}))
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{MaxRequestsInFlight: 4}))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintln(w, "kvm_tel exporter; metrics at /metrics")
	})
	server := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("listening on %s", *listen)
	log.Fatal(server.ListenAndServe())
}

// writeSnapshot gathers every registered collector once. Health gauges are part
// of the output, so a failed source appears as an explicit zero, not a gap.
func writeSnapshot(output io.Writer, gatherer prometheus.Gatherer) error {
	families, err := gatherer.Gather()
	if err != nil {
		return fmt.Errorf("gather metrics: %w", err)
	}
	encoder := expfmt.NewEncoder(output, expfmt.NewFormat(expfmt.TypeTextPlain))
	for _, family := range families {
		if err := encoder.Encode(family); err != nil {
			return fmt.Errorf("write %s: %w", family.GetName(), err)
		}
	}
	return nil
}

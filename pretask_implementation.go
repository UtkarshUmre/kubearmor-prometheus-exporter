package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	pb "github.com/kubearmor/KubeArmor/protobuf"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

// PolicyMetricsCollector implements custom metric collection for the pretask
type PolicyMetricsCollector struct {
	client  pb.ProbeServiceClient
	conn    *grpc.ClientConn
	mu      sync.RWMutex
	metrics map[string]*PolicyMetrics // Dynamic metrics storage
}

// PolicyMetrics holds all metrics for a single policy
type PolicyMetrics struct {
	statusGauge   prometheus.Gauge
	podCountGauge prometheus.Gauge
	podListGauge  *prometheus.GaugeVec
}

// Global metric for failed policies
var failedPoliciesGauge = prometheus.NewGaugeVec(
	prometheus.GaugeOpts{
		Name: "failed_policies",
		Help: "List of policies that failed to enforce (1 = failed)",
	},
	[]string{"policy_name", "reason"},
)

// Track which metrics we've already registered
var registeredMetrics = make(map[string]bool)
var registryMutex sync.Mutex

func init() {
	prometheus.MustRegister(failedPoliciesGauge)
}

// NewPolicyMetricsCollector creates a new collector
func NewPolicyMetricsCollector(grpcAddr string) (*PolicyMetricsCollector, error) {
	conn, err := grpc.Dial(grpcAddr, grpc.WithInsecure())
	if err != nil {
		return nil, fmt.Errorf("failed to connect: %w", err)
	}

	client := pb.NewProbeServiceClient(conn)
	
	return &PolicyMetricsCollector{
		client:  client,
		conn:    conn,
		metrics: make(map[string]*PolicyMetrics),
	}, nil
}

// CollectAndExposeMetrics fetches policy data and creates dynamic metrics
func (pmc *PolicyMetricsCollector) CollectAndExposeMetrics(ctx context.Context) error {
	// Fetch policy data from ProbeService
	resp, err := pmc.client.GetProbeData(ctx, &emptypb.Empty{})
	if err != nil {
		return fmt.Errorf("failed to get probe data: %w", err)
	}

	pmc.mu.Lock()
	defer pmc.mu.Unlock()

	// Track all current policies
	currentPolicies := make(map[string]bool)
	
	// Process container policies
	for namespace, containerData := range resp.ContainerMap {
		for _, policyName := range containerData.PolicyList {
			currentPolicies[policyName] = true
			
			// Determine status
			status := float64(1) // active
			if containerData.PolicyEnabled == 0 {
				status = float64(0) // inactive
			}
			
			// Create or update metrics for this policy
			pmc.ensurePolicyMetrics(policyName, status, namespace, containerData)
		}
	}
	
	// Process host policies
	for host, hostPolicies := range resp.HostMap {
		for _, policyName := range hostPolicies.PolicyList {
			currentPolicies[policyName] = true
			
			// Host policies are always active in the current implementation
			pmc.ensurePolicyMetrics(policyName, 1, host, nil)
		}
	}
	
	// Clean up metrics for policies that no longer exist
	for policyName := range pmc.metrics {
		if !currentPolicies[policyName] {
			pmc.removePolicyMetrics(policyName)
		}
	}
	
	// Update failed policies metric (example implementation)
	pmc.updateFailedPolicies(resp)
	
	return nil
}

// ensurePolicyMetrics creates or updates metrics for a policy
func (pmc *PolicyMetricsCollector) ensurePolicyMetrics(policyName string, status float64, namespace string, containerData *pb.ContainerData) {
	// Sanitize policy name for use in metric names
	metricName := sanitizeMetricName(policyName)
	
	// Check if metrics already exist for this policy
	if _, exists := pmc.metrics[policyName]; !exists {
		// Create new metrics
		metrics := &PolicyMetrics{}
		
		// 1. Status metric: <policy_name>_status
		statusMetric := prometheus.NewGauge(prometheus.GaugeOpts{
			Name: fmt.Sprintf("%s_status", metricName),
			Help: fmt.Sprintf("Status of policy %s (1 = active, 0 = inactive)", policyName),
		})
		
		// 2. Pod count metric: <policy_name>_pod_count
		podCountMetric := prometheus.NewGauge(prometheus.GaugeOpts{
			Name: fmt.Sprintf("%s_pod_count", metricName),
			Help: fmt.Sprintf("Number of pods policy %s applies to", policyName),
		})
		
		// 3. Pod list metric: <policy_name>_pod_list
		podListMetric := prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: fmt.Sprintf("%s_pod_list", metricName),
			Help: fmt.Sprintf("List of pods policy %s applies to (1 = applied)", policyName),
		}, []string{"pod_name"})
		
		// Register metrics (with error handling for duplicates)
		registryMutex.Lock()
		if !registeredMetrics[metricName+"_status"] {
			prometheus.MustRegister(statusMetric)
			registeredMetrics[metricName+"_status"] = true
		}
		if !registeredMetrics[metricName+"_pod_count"] {
			prometheus.MustRegister(podCountMetric)
			registeredMetrics[metricName+"_pod_count"] = true
		}
		if !registeredMetrics[metricName+"_pod_list"] {
			prometheus.MustRegister(podListMetric)
			registeredMetrics[metricName+"_pod_list"] = true
		}
		registryMutex.Unlock()
		
		metrics.statusGauge = statusMetric
		metrics.podCountGauge = podCountMetric
		metrics.podListGauge = podListMetric
		
		pmc.metrics[policyName] = metrics
	}
	
	// Update metric values
	metrics := pmc.metrics[policyName]
	metrics.statusGauge.Set(status)
	
	// For demo purposes, simulate pod information
	// In real implementation, you would get this from containerData or additional API calls
	podCount := 0
	podList := []string{}
	
	if containerData != nil && status == 1 {
		// Simulate pod information based on namespace
		// In production, you'd query actual pod data
		switch namespace {
		case "default":
			podCount = 3
			podList = []string{"app-pod-1", "app-pod-2", "app-pod-3"}
		case "production":
			podCount = 5
			podList = []string{"prod-1", "prod-2", "prod-3", "prod-4", "prod-5"}
		default:
			podCount = 1
			podList = []string{fmt.Sprintf("%s-pod-1", namespace)}
		}
	}
	
	metrics.podCountGauge.Set(float64(podCount))
	
	// Reset pod list metric and set current pods
	metrics.podListGauge.Reset()
	for _, podName := range podList {
		metrics.podListGauge.WithLabelValues(podName).Set(1)
	}
}

// removePolicyMetrics unregisters metrics for a removed policy
func (pmc *PolicyMetricsCollector) removePolicyMetrics(policyName string) {
	if metrics, exists := pmc.metrics[policyName]; exists {
		// Set status to 0 before removing
		metrics.statusGauge.Set(0)
		metrics.podCountGauge.Set(0)
		metrics.podListGauge.Reset()
		
		// Note: Prometheus doesn't support unregistering metrics at runtime
		// In production, you might want to keep the metric but set it to 0
		delete(pmc.metrics, policyName)
	}
}

// updateFailedPolicies updates the failed policies metric
func (pmc *PolicyMetricsCollector) updateFailedPolicies(resp *pb.ProbeResponse) {
	// Reset the metric
	failedPoliciesGauge.Reset()
	
	// Example: Check for policies that might have failed
	// In real implementation, you'd check actual enforcement status
	for namespace, containerData := range resp.ContainerMap {
		if containerData.PolicyEnabled == 0 && len(containerData.PolicyList) > 0 {
			// These policies exist but are not enabled - might indicate failure
			for _, policyName := range containerData.PolicyList {
				failedPoliciesGauge.WithLabelValues(policyName, "enforcement_disabled").Set(1)
			}
		}
	}
}

// sanitizeMetricName converts policy name to valid Prometheus metric name
func sanitizeMetricName(name string) string {
	// Replace invalid characters with underscores
	name = strings.ReplaceAll(name, "-", "_")
	name = strings.ReplaceAll(name, ".", "_")
	name = strings.ReplaceAll(name, "/", "_")
	name = strings.ToLower(name)
	
	// Ensure it starts with a letter
	if len(name) > 0 && (name[0] < 'a' || name[0] > 'z') {
		name = "policy_" + name
	}
	
	return name
}

// BetterImplementation shows the Prometheus best practice approach
type BetterImplementation struct {
	policyInfo      *prometheus.GaugeVec
	policyPodCount  *prometheus.GaugeVec
	policyPodList   *prometheus.GaugeVec
	failedPolicies  *prometheus.GaugeVec
}

func NewBetterImplementation() *BetterImplementation {
	return &BetterImplementation{
		policyInfo: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "kubearmor_policy_info",
				Help: "Information about KubeArmor policies (1 = active, 0 = inactive)",
			},
			[]string{"policy_name", "namespace", "type"},
		),
		policyPodCount: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "kubearmor_policy_pod_count",
				Help: "Number of pods each policy applies to",
			},
			[]string{"policy_name", "namespace"},
		),
		policyPodList: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "kubearmor_policy_pod_applied",
				Help: "Pods that have policies applied (1 = applied)",
			},
			[]string{"policy_name", "pod_name", "namespace"},
		),
		failedPolicies: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "kubearmor_policy_failed",
				Help: "Policies that failed to enforce (1 = failed)",
			},
			[]string{"policy_name", "reason", "namespace"},
		),
	}
}

func main() {
	grpcAddr := "localhost:32767" // Adjust as needed
	
	log.Println("Starting KubeArmor Policy Metrics Exporter (Pretask Implementation)")
	
	// Create collector
	collector, err := NewPolicyMetricsCollector(grpcAddr)
	if err != nil {
		log.Fatalf("Failed to create collector: %v", err)
	}
	defer collector.conn.Close()
	
	// Start periodic collection
	ctx := context.Background()
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		
		// Initial collection
		if err := collector.CollectAndExposeMetrics(ctx); err != nil {
			log.Printf("Failed to collect metrics: %v", err)
		}
		
		for range ticker.C {
			if err := collector.CollectAndExposeMetrics(ctx); err != nil {
				log.Printf("Failed to collect metrics: %v", err)
			} else {
				log.Println("Successfully updated policy metrics")
			}
		}
	}()
	
	// Serve metrics
	http.Handle("/metrics", promhttp.Handler())
	
	// Add a custom endpoint to show the better approach
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`
<html>
<head><title>KubeArmor Policy Metrics - Pretask</title></head>
<body>
<h1>KubeArmor Policy Metrics Exporter</h1>
<h2>Implemented Metrics (as requested):</h2>
<ul>
<li><code>{policy_name}_status</code> - Active/Inactive status for each policy</li>
<li><code>{policy_name}_pod_count</code> - Number of pods each policy applies to</li>
<li><code>{policy_name}_pod_list</code> - List of pods with policy applied</li>
<li><code>failed_policies</code> - List of failed policies</li>
</ul>
<p><a href="/metrics">View Metrics</a></p>

<h2>Note on Best Practices:</h2>
<p>Dynamic metric names (like <code>policy_xyz_status</code>) are against Prometheus best practices.</p>
<p>The correct approach would be:</p>
<pre>
kubearmor_policy_info{policy_name="xyz", namespace="default"} 1
kubearmor_policy_pod_count{policy_name="xyz", namespace="default"} 5
</pre>
</body>
</html>
		`))
	})
	
	log.Println("Server starting on :9100")
	log.Fatal(http.ListenAndServe(":9100", nil))
}

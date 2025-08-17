package main

import (
	"context"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Create a custom registry to avoid default Go metrics
var customRegistry = prometheus.NewRegistry()

// PolicyInfo represents a policy's information
type PolicyInfo struct {
	Name      string
	Namespace string
	Status    string // "active" or "inactive"
	PodCount  int
	PodList   []string
}

// PolicyMetricsCollector manages dynamic metrics
type PolicyMetricsCollector struct {
	mu       sync.RWMutex
	policies map[string]*PolicyInfo
	metrics  map[string]*PolicyMetrics
}

// PolicyMetrics holds Prometheus metrics for a policy
type PolicyMetrics struct {
	statusGauge   prometheus.Gauge
	podCountGauge prometheus.Gauge
	podListGauge  *prometheus.GaugeVec
}

// Global metrics
var (
	failedPoliciesGauge = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "failed_policies",
			Help: "List of policies that failed to enforce (1 = failed)",
		},
		[]string{"policy_name", "reason"},
	)
	
	registeredMetrics = make(map[string]bool)
	registryMutex     sync.Mutex
)

func init() {
	// Register to custom registry instead of default
	customRegistry.MustRegister(failedPoliciesGauge)
}

// NewPolicyMetricsCollector creates a new collector
func NewPolicyMetricsCollector() *PolicyMetricsCollector {
	return &PolicyMetricsCollector{
		policies: make(map[string]*PolicyInfo),
		metrics:  make(map[string]*PolicyMetrics),
	}
}

// SimulatePolicyData simulates policy data that would come from KubeArmor
func (pmc *PolicyMetricsCollector) SimulatePolicyData() {
	pmc.mu.Lock()
	defer pmc.mu.Unlock()

	// Simulate some policies
	simulatedPolicies := []PolicyInfo{
		{
			Name:      "block-package-management",
			Namespace: "default",
			Status:    "active",
			PodCount:  3,
			PodList:   []string{"webapp-1", "webapp-2", "webapp-3"},
		},
		{
			Name:      "allow-system-monitoring",
			Namespace: "kube-system",
			Status:    "active",
			PodCount:  2,
			PodList:   []string{"prometheus-1", "grafana-1"},
		},
		{
			Name:      "audit-file-access",
			Namespace: "production",
			Status:    "inactive",
			PodCount:  0,
			PodList:   []string{},
		},
		{
			Name:      "restrict-network-access",
			Namespace: "default",
			Status:    "active",
			PodCount:  5,
			PodList:   []string{"api-1", "api-2", "api-3", "worker-1", "worker-2"},
		},
	}

	// Update policies map
	for _, policy := range simulatedPolicies {
		pmc.policies[policy.Name] = &policy
	}
}

// UpdateMetrics updates Prometheus metrics based on policy data
func (pmc *PolicyMetricsCollector) UpdateMetrics() {
	pmc.mu.Lock()
	defer pmc.mu.Unlock()

	// Track current policies
	currentPolicies := make(map[string]bool)

	// Update metrics for each policy
	for _, policy := range pmc.policies {
		currentPolicies[policy.Name] = true
		pmc.ensurePolicyMetrics(policy)
	}

	// Remove metrics for deleted policies
	for policyName := range pmc.metrics {
		if !currentPolicies[policyName] {
			pmc.removePolicyMetrics(policyName)
		}
	}

	// Update failed policies
	pmc.updateFailedPolicies()
}

// ensurePolicyMetrics creates or updates metrics for a policy
func (pmc *PolicyMetricsCollector) ensurePolicyMetrics(policy *PolicyInfo) {
	metricName := sanitizeMetricName(policy.Name)
	
	// Check if metrics already exist
	if _, exists := pmc.metrics[policy.Name]; !exists {
		metrics := &PolicyMetrics{}
		
		// Create status metric: <policy_name>_status
		statusMetric := prometheus.NewGauge(prometheus.GaugeOpts{
			Name: fmt.Sprintf("%s_status", metricName),
			Help: fmt.Sprintf("Status of policy %s (1 = active, 0 = inactive)", policy.Name),
		})
		
		// Create pod count metric: <policy_name>_pod_count
		podCountMetric := prometheus.NewGauge(prometheus.GaugeOpts{
			Name: fmt.Sprintf("%s_pod_count", metricName),
			Help: fmt.Sprintf("Number of pods policy %s applies to", policy.Name),
		})
		
		// Create pod list metric: <policy_name>_pod_list
		podListMetric := prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: fmt.Sprintf("%s_pod_list", metricName),
			Help: fmt.Sprintf("List of pods policy %s applies to (1 = applied)", policy.Name),
		}, []string{"pod_name"})
		
		// Register metrics to custom registry
		registryMutex.Lock()
		if !registeredMetrics[metricName+"_status"] {
			customRegistry.MustRegister(statusMetric)
			registeredMetrics[metricName+"_status"] = true
		}
		if !registeredMetrics[metricName+"_pod_count"] {
			customRegistry.MustRegister(podCountMetric)
			registeredMetrics[metricName+"_pod_count"] = true
		}
		if !registeredMetrics[metricName+"_pod_list"] {
			customRegistry.MustRegister(podListMetric)
			registeredMetrics[metricName+"_pod_list"] = true
		}
		registryMutex.Unlock()
		
		metrics.statusGauge = statusMetric
		metrics.podCountGauge = podCountMetric
		metrics.podListGauge = podListMetric
		
		pmc.metrics[policy.Name] = metrics
	}
	
	// Update metric values
	metrics := pmc.metrics[policy.Name]
	
	// Set status
	if policy.Status == "active" {
		metrics.statusGauge.Set(1)
	} else {
		metrics.statusGauge.Set(0)
	}
	
	// Set pod count
	metrics.podCountGauge.Set(float64(policy.PodCount))
	
	// Update pod list
	metrics.podListGauge.Reset()
	for _, podName := range policy.PodList {
		metrics.podListGauge.WithLabelValues(podName).Set(1)
	}
}

// removePolicyMetrics handles removal of policy metrics
func (pmc *PolicyMetricsCollector) removePolicyMetrics(policyName string) {
	if metrics, exists := pmc.metrics[policyName]; exists {
		metrics.statusGauge.Set(0)
		metrics.podCountGauge.Set(0)
		metrics.podListGauge.Reset()
		delete(pmc.metrics, policyName)
	}
}

// updateFailedPolicies updates the failed policies metric
func (pmc *PolicyMetricsCollector) updateFailedPolicies() {
	failedPoliciesGauge.Reset()
	
	for _, policy := range pmc.policies {
		if policy.Status == "inactive" {
			failedPoliciesGauge.WithLabelValues(policy.Name, "enforcement_disabled").Set(1)
		}
		// Simulate random failures for demo
		if rand.Float32() < 0.1 { // 10% chance of failure
			failedPoliciesGauge.WithLabelValues(policy.Name, "random_failure").Set(1)
		}
	}
}

// sanitizeMetricName converts policy name to valid Prometheus metric name
func sanitizeMetricName(name string) string {
	name = strings.ReplaceAll(name, "-", "_")
	name = strings.ReplaceAll(name, ".", "_")
	name = strings.ReplaceAll(name, "/", "_")
	name = strings.ToLower(name)
	
	if len(name) > 0 && (name[0] < 'a' || name[0] > 'z') {
		name = "policy_" + name
	}
	
	return name
}

// SimulateRuntimeChanges simulates policy changes during runtime
func (pmc *PolicyMetricsCollector) SimulateRuntimeChanges() {
	pmc.mu.Lock()
	defer pmc.mu.Unlock()

	// Randomly change policy status
	for _, policy := range pmc.policies {
		if rand.Float32() < 0.2 { // 20% chance of status change
			if policy.Status == "active" {
				policy.Status = "inactive"
				policy.PodCount = 0
				policy.PodList = []string{}
			} else {
				policy.Status = "active"
				policy.PodCount = rand.Intn(5) + 1
				// Generate pod list
				policy.PodList = []string{}
				for i := 0; i < policy.PodCount; i++ {
					policy.PodList = append(policy.PodList, fmt.Sprintf("%s-pod-%d", policy.Namespace, i+1))
				}
			}
		}
	}

	// Occasionally add a new policy
	if rand.Float32() < 0.1 { // 10% chance
		newPolicy := PolicyInfo{
			Name:      fmt.Sprintf("dynamic-policy-%d", time.Now().Unix()),
			Namespace: "default",
			Status:    "active",
			PodCount:  rand.Intn(3) + 1,
			PodList:   []string{fmt.Sprintf("dynamic-pod-%d", time.Now().Unix())},
		}
		pmc.policies[newPolicy.Name] = &newPolicy
	}
}

func main() {
	log.Println("Starting KubeArmor Policy Metrics Exporter (Custom Metrics Only)")
	
	// Create collector
	collector := NewPolicyMetricsCollector()
	
	// Initialize with simulated data
	collector.SimulatePolicyData()
	collector.UpdateMetrics()
	
	// Start periodic updates
	ctx := context.Background()
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		
		for {
			select {
			case <-ticker.C:
				// Simulate some runtime changes
				collector.SimulateRuntimeChanges()
				collector.UpdateMetrics()
				log.Println("Updated policy metrics")
			case <-ctx.Done():
				return
			}
		}
	}()
	
	// Create custom handler for metrics using our custom registry
	customHandler := promhttp.HandlerFor(
		customRegistry,
		promhttp.HandlerOpts{
			EnableOpenMetrics: false,
		},
	)
	
	// Serve only custom metrics
	http.Handle("/metrics", customHandler)
	
	// Home page with information
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		collector.mu.RLock()
		defer collector.mu.RUnlock()
		
		html := `
<html>
<head>
<title>KubeArmor Policy Metrics - Pretask</title>
<style>
table { border-collapse: collapse; margin: 20px 0; }
th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
th { background-color: #f2f2f2; }
.active { color: green; font-weight: bold; }
.inactive { color: red; font-weight: bold; }
</style>
</head>
<body>
<h1>KubeArmor Policy Metrics Exporter (Custom Metrics Only)</h1>
<h2>Current Policies:</h2>
<table>
<tr><th>Policy Name</th><th>Status</th><th>Pod Count</th><th>Namespace</th></tr>
`
		for _, policy := range collector.policies {
			statusClass := policy.Status
			html += fmt.Sprintf("<tr><td>%s</td><td class='%s'>%s</td><td>%d</td><td>%s</td></tr>",
				policy.Name, statusClass, policy.Status, policy.PodCount, policy.Namespace)
		}
		
		html += `
</table>
<h2>Exposed Metrics:</h2>
<ul>
<li>✅ <code>{policy_name}_status</code> - Status of each policy (1=active, 0=inactive)</li>
<li>✅ <code>{policy_name}_pod_count</code> - Number of pods each policy applies to</li>
<li>✅ <code>{policy_name}_pod_list</code> - List of pods with policy applied</li>
<li>✅ <code>failed_policies</code> - Policies that failed to enforce</li>
</ul>
<p><a href="/metrics">View Raw Metrics</a> (Only custom metrics, no Go runtime metrics)</p>
<h2>Features:</h2>
<ul>
<li>Dynamic metric creation for each policy</li>
<li>Updates every 30 seconds</li>
<li>Simulates policy status changes</li>
<li>No default Go/process metrics included</li>
</ul>
<h2>Note:</h2>
<p>This implementation creates metrics dynamically as requested (<code>policy_name_status</code>) but note that Prometheus best practice would be to use labels: <code>policy_status{name="policy_name"}</code></p>
</body>
</html>
`
		w.Write([]byte(html))
	})
	
	log.Println("Server starting on :9100")
	log.Println("Visit http://localhost:9100 for the dashboard")
	log.Println("Visit http://localhost:9100/metrics for custom metrics only")
	log.Fatal(http.ListenAndServe(":9100", nil))
}

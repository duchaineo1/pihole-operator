package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	cachev1alpha1 "github.com/duchaineo1/pihole-operator/api/v1alpha1"
)

var _ = Describe("Clustering", func() {
	const name = "test-cluster"
	var (
		ctx           context.Context
		nn            types.NamespacedName
		reconciler    *PiholeReconciler
		clusterStatus int
		clusterBody   string
		servers       []*httptest.Server
		writes        []*atomic.Int32
	)

	sync := func(config string) string {
		return fmt.Sprintf(`{"config":{"hash":%q},"gravity":{"hash":"g"}}`, config)
	}
	status := func(running bool, peer string) string {
		return fmt.Sprintf(`{"cluster":{"running":%t,"node":{"sync":%s},"peers":[
			{"self":true,"reachable":true,"sync":%s},{"self":false,"reachable":true,"sync":%s}]}}`,
			running, sync("c"), sync(""), peer)
	}
	doReconcile := func() {
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
	}
	getPihole := func() *cachev1alpha1.Pihole {
		pihole := &cachev1alpha1.Pihole{}
		ExpectWithOffset(1, k8sClient.Get(ctx, nn, pihole)).To(Succeed())
		return pihole
	}
	condition := func() *metav1.Condition {
		return meta.FindStatusCondition(getPihole().Status.Conditions, typeClusteredPihole)
	}
	// writesAfterApply syncs a Whitelist and returns how many domains each pod received.
	writesAfterApply := func() []int32 {
		whitelist := &cachev1alpha1.Whitelist{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec:       cachev1alpha1.WhitelistSpec{Domains: []string{"allowed.example"}, Enabled: true},
		}
		ExpectWithOffset(1, k8sClient.Create(ctx, whitelist)).To(Succeed())
		r := &WhitelistReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), BaseURLOverride: reconciler.BaseURLOverride}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(whitelist)})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		return []int32{writes[0].Load(), writes[1].Load()}
	}

	BeforeEach(func() {
		ctx = context.Background()
		nn = types.NamespacedName{Name: name, Namespace: "default"}
		clusterStatus, clusterBody = http.StatusOK, status(true, sync("c"))
		overrides := map[string]string{}
		servers, writes = nil, nil
		for i := range int32(2) {
			count := &atomic.Int32{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/api/auth":
					resp := PiholeAuthResponse{}
					resp.Session.Valid, resp.Session.SID, resp.Session.Validity = true, "sid", 600
					_ = json.NewEncoder(w).Encode(resp)
				case r.URL.Path == "/api/cluster/status":
					w.WriteHeader(clusterStatus)
					_, _ = w.Write([]byte(clusterBody))
				case r.URL.Path == "/api/domains/allow/exact" && r.Method == http.MethodPost:
					count.Add(1)
					w.WriteHeader(http.StatusCreated)
				default:
					_, _ = w.Write([]byte(`{}`))
				}
			}))
			servers, writes = append(servers, srv), append(writes, count)
			overrides[PodCacheKey("default", name, i)] = srv.URL
		}
		reconciler = &PiholeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), BaseURLOverride: overrides}

		Expect(k8sClient.Create(ctx, &cachev1alpha1.Pihole{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: cachev1alpha1.PiholeSpec{
				Size:       ptr.To(int32(2)),
				Clustering: &cachev1alpha1.PiholeClusteringConfig{Enabled: true},
			},
		})).To(Succeed())
	})

	AfterEach(func() {
		for _, srv := range servers {
			srv.Close()
		}
		whitelist := &cachev1alpha1.Whitelist{}
		if err := k8sClient.Get(ctx, nn, whitelist); err == nil {
			whitelist.Finalizers = nil
			Expect(k8sClient.Update(ctx, whitelist)).To(Succeed())
			Expect(k8sClient.Delete(ctx, whitelist)).To(Succeed())
		}
		// envtest runs no garbage collector, so owned objects outlive the Pihole.
		meta := func(suffix string) metav1.ObjectMeta {
			return metav1.ObjectMeta{Name: name + suffix, Namespace: "default"}
		}
		for _, obj := range []client.Object{
			&cachev1alpha1.Pihole{ObjectMeta: meta("")},
			&appsv1.StatefulSet{ObjectMeta: meta("")},
			&corev1.Secret{ObjectMeta: meta("-admin")},
			&corev1.Secret{ObjectMeta: meta("-cluster-secret")},
			&corev1.Service{ObjectMeta: meta("-web")},
			&corev1.Service{ObjectMeta: meta("-dns")},
			&corev1.Service{ObjectMeta: meta("-headless")},
		} {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed())
		}
	})

	It("configures the pods and removes the configuration again", func() {
		doReconcile()
		sts := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, nn, sts)).To(Succeed())
		container := sts.Spec.Template.Spec.Containers[0]
		Expect(container.Env).To(ContainElements(
			corev1.EnvVar{Name: clusterEnabledEnv, Value: "true"},
			corev1.EnvVar{Name: clusterMembersEnv, Value: "https://test-cluster-0.test-cluster-headless.default.svc.cluster.local;" +
				"https://test-cluster-1.test-cluster-headless.default.svc.cluster.local"},
		))
		Expect(container.VolumeMounts).To(ContainElement(HaveField("MountPath", clusterSecretPath)))
		generation := sts.Generation

		doReconcile()
		Expect(k8sClient.Get(ctx, nn, sts)).To(Succeed())
		Expect(sts.Generation).To(Equal(generation), "the secret and settings must be stable")

		pihole := getPihole()
		pihole.Spec.Clustering = nil
		Expect(k8sClient.Update(ctx, pihole)).To(Succeed())
		doReconcile()
		doReconcile()
		Expect(k8sClient.Get(ctx, nn, sts)).To(Succeed())
		container = sts.Spec.Template.Spec.Containers[0]
		Expect(container.Env).NotTo(ContainElement(HaveField("Name", HavePrefix("FTLCONF_cluster"))))
		Expect(container.VolumeMounts).NotTo(ContainElement(HaveField("Name", clusterSecretVolume)))
		Expect(sts.Spec.Template.Spec.Volumes).NotTo(ContainElement(HaveField("Name", clusterSecretVolume)))
		Expect(condition()).To(BeNil())
	})

	It("writes to one pod once Pi-hole confirms the cluster", func() {
		doReconcile()
		doReconcile()
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))
		Expect(condition().Reason).To(Equal("InSync"))
		Expect(writesAfterApply()).To(Equal([]int32{1, 0}))
	})

	It("writes to the pod behind the web Service", func() {
		doReconcile()
		doReconcile()
		service := &corev1.Service{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name + "-web", Namespace: "default"}, service)).To(Succeed())
		service.Spec.Selector[podNameLabel] = name + "-1"
		Expect(k8sClient.Update(ctx, service)).To(Succeed())
		Expect(writesAfterApply()).To(Equal([]int32{0, 1}))
	})

	It("keeps writing to every pod on a version without clustering", func() {
		clusterStatus = http.StatusNotFound
		doReconcile()
		doReconcile()
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))
		Expect(condition().Reason).To(Equal("Unsupported"))
		Expect(writesAfterApply()).To(Equal([]int32{1, 1}))
	})

	It("writes to every pod again after a spec change, until the cluster is confirmed", func() {
		doReconcile()
		doReconcile()
		pihole := getPihole()
		pihole.Spec.Image = "docker.io/pihole/pihole:other"
		Expect(k8sClient.Update(ctx, pihole)).To(Succeed())
		Expect(writesAfterApply()).To(Equal([]int32{1, 1}))
	})

	It("reports pods that are still syncing", func() {
		clusterBody = status(true, sync("old"))
		doReconcile()
		doReconcile()
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))
		Expect(condition().Reason).To(Equal("Syncing"))
		Expect(condition().Message).To(Equal("1/2 pods in sync"))
	})

	It("keeps the last result while Pi-hole is unreachable", func() {
		doReconcile()
		doReconcile()
		clusterStatus = http.StatusServiceUnavailable
		doReconcile()
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))
	})

	It("rejects more than 8 clustered pods", func() {
		pihole := getPihole()
		pihole.Spec.Size = ptr.To(int32(9))
		Expect(k8sClient.Update(ctx, pihole)).To(MatchError(ContainSubstring("at most 8 pods")))
	})
})

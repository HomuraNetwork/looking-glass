package server

import (
	"hlg/internal/download"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLivePublicReload(t *testing.T) {
	opts := PublicOptions{Features: []string{"download"}}
	h, reload := NewReloadablePublicHandler(opts)
	check := func(want string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/info", nil))
		if !strings.Contains(w.Body.String(), want) {
			t.Fatal(w.Body.String())
		}
	}
	check("download")
	opts.Features = []string{"ping"}
	reload(opts)
	check("ping")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/download/old/10M", nil))
	if w.Code != 403 {
		t.Fatal("disabled download accepted")
	}
}

func TestLiveLimitsPreserveCharges(t *testing.T) {
	limits := download.BudgetLimits{MaxRequestsPerToken: 3}
	budget := download.NewBudget(limits)
	if !budget.Allow("test", 123, time.Now()) {
		t.Fatal("first request denied")
	}
	limits.MaxRequestsPerToken = 1
	budget.SetLimits(limits)
	if budget.Allow("test", 123, time.Now()) {
		t.Fatal("lost download usage")
	}
	l := newIPJobLimiter(2)
	release, _ := l.acquire("ip")
	l.setLimit(1)
	if _, ok := l.acquire("ip"); ok {
		t.Fatal("lost active job")
	}
	release()
	if release, ok := l.acquire("ip"); !ok {
		t.Fatal("did not release job")
	} else {
		release()
	}
}

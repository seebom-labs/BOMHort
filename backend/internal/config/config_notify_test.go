package config

import (
	"testing"
	"time"
)

func TestNotificationConfigDefaultsAndParsing(t *testing.T) {
	t.Setenv("NOTIFICATION_RULES_FILE", "")
	t.Setenv("NOTIFICATION_RULES_SOURCE", "")
	t.Setenv("NOTIFICATION_RULES_SOURCE_TOKEN", "")
	t.Setenv("NOTIFICATION_RULES_REFRESH_INTERVAL", "")
	t.Setenv("NOTIFICATION_DRY_RUN", "")
	t.Setenv("NOTIFICATION_ALLOW_INSECURE_HTTP", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() defaults failed: %v", err)
	}
	if cfg.NotificationRulesFile != "/data/config/notification-rules.json" {
		t.Errorf("NotificationRulesFile = %q", cfg.NotificationRulesFile)
	}
	if cfg.NotificationRulesRefreshInterval != 60*time.Second {
		t.Errorf("NotificationRulesRefreshInterval = %v, want 60s", cfg.NotificationRulesRefreshInterval)
	}
	if cfg.NotificationDryRun || cfg.NotificationAllowInsecureHTTP {
		t.Errorf("expected dry-run and allow-insecure-http false by default")
	}

	t.Setenv("NOTIFICATION_RULES_FILE", "/custom/notification-rules.json")
	t.Setenv("NOTIFICATION_RULES_SOURCE", "https://example.com/rules.json")
	t.Setenv("NOTIFICATION_RULES_SOURCE_TOKEN", "tok")
	t.Setenv("NOTIFICATION_RULES_REFRESH_INTERVAL", "2m")
	t.Setenv("NOTIFICATION_DRY_RUN", "true")
	t.Setenv("NOTIFICATION_ALLOW_INSECURE_HTTP", "true")

	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() custom failed: %v", err)
	}
	if cfg.NotificationRulesFile != "/custom/notification-rules.json" ||
		cfg.NotificationRulesSource != "https://example.com/rules.json" ||
		cfg.NotificationRulesSourceToken != "tok" ||
		cfg.NotificationRulesRefreshInterval != 2*time.Minute ||
		!cfg.NotificationDryRun || !cfg.NotificationAllowInsecureHTTP {
		t.Fatalf("unexpected custom config: %+v", cfg)
	}

	t.Setenv("NOTIFICATION_RULES_REFRESH_INTERVAL", "-5s")
	if _, err := Load(); err == nil {
		t.Fatal("expected error for negative NOTIFICATION_RULES_REFRESH_INTERVAL")
	}
}

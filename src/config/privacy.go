package config

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

var privacyVersionPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

func validatePrivacy(cfg *Config) []string {
	defaults := Default("").Server.Privacy
	p := &cfg.Server.Privacy
	warnings := make([]string, 0)
	checkText := func(key string, value *string, fallback string, max int) {
		if utf8.RuneCountInString(*value) <= max {
			return
		}
		warnings = append(warnings, "invalid "+key+", using default")
		*value = fallback
	}
	checkText("privacy.consent.message", &p.Consent.Message, defaults.Consent.Message, 2000)
	checkText("privacy.consent.message_if_sold", &p.Consent.MessageIfSold, defaults.Consent.MessageIfSold, 2000)
	checkText("privacy.retention.period", &p.Retention.Period.Plain, defaults.Retention.Period.Plain, 2000)
	if p.Retention.Period.Values != nil {
		valid := true
		for _, value := range p.Retention.Period.Values {
			if utf8.RuneCountInString(value) > 2000 {
				valid = false
				break
			}
		}
		if !valid {
			warnings = append(warnings, "invalid privacy.retention.period, using default")
			p.Retention.Period = defaults.Retention.Period
		}
	}
	checkText("privacy.consent.buttons_accept", &p.Consent.ButtonsAccept, defaults.Consent.ButtonsAccept, 40)
	checkText("privacy.consent.buttons_decline", &p.Consent.ButtonsDecline, defaults.Consent.ButtonsDecline, 40)
	checkText("privacy.consent.preferences_text", &p.Consent.PreferencesText, defaults.Consent.PreferencesText, 40)
	checkText("privacy.consent.policy_text", &p.Consent.PolicyText, defaults.Consent.PolicyText, 80)
	if !p.Consent.ShowUntilAcknowledged {
		warnings = append(warnings, "invalid privacy.consent.show_until_acknowledged, using default true")
		p.Consent.ShowUntilAcknowledged = true
	}
	if p.Consent.PolicyVersion != "" && !privacyVersionPattern.MatchString(p.Consent.PolicyVersion) {
		warnings = append(warnings, "invalid privacy.consent.policy_version, using default")
		p.Consent.PolicyVersion = defaults.Consent.PolicyVersion
	}
	if !validPrivacyPolicyURL(p.Consent.PolicyURL) {
		warnings = append(warnings, "invalid privacy.consent.policy_url, using default")
		p.Consent.PolicyURL = defaults.Consent.PolicyURL
	}
	if len(p.Data.Sharing) > 20 {
		warnings = append(warnings, "invalid privacy.data.sharing, using defaults")
		p.Data.Sharing = defaults.Data.Sharing
	} else {
		for index := range p.Data.Sharing {
			share := &p.Data.Sharing[index]
			if overTextLimit(share.Condition, 500) || overTextLimit(share.When, 500) || overTextLimit(share.Data, 500) {
				warnings = append(warnings, fmt.Sprintf("invalid privacy.data.sharing[%d], using defaults", index))
				p.Data.Sharing = defaults.Data.Sharing
				break
			}
		}
	}
	if len(p.ThirdParty.Services) > 50 {
		warnings = append(warnings, "invalid privacy.third_party.services, using defaults")
		p.ThirdParty.Services = defaults.ThirdParty.Services
	} else {
		for index := range p.ThirdParty.Services {
			service := &p.ThirdParty.Services[index]
			if strings.TrimSpace(service.Name) == "" || strings.TrimSpace(service.Purpose) == "" ||
				!validHTTPSURL(service.PolicyURL) || overTextLimit(service.Name, 200) ||
				overTextLimit(service.Purpose, 200) || overTextLimit(service.DataSent, 200) {
				warnings = append(warnings, fmt.Sprintf("invalid privacy.third_party.services[%d], using defaults", index))
				p.ThirdParty.Services = defaults.ThirdParty.Services
				break
			}
		}
	}
	return warnings
}

func validatePrivacyForSave(p Privacy) error {
	cfg := Default("")
	cfg.Server.Privacy = p
	if warnings := validatePrivacy(cfg); len(warnings) > 0 {
		return fmt.Errorf("config: %s", warnings[0])
	}
	return nil
}

func overTextLimit(value string, limit int) bool {
	return utf8.RuneCountInString(value) > limit
}

func validPrivacyPolicyURL(value string) bool {
	if strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") {
		return true
	}
	return validHTTPSURL(value)
}

func validHTTPSURL(value string) bool {
	parsed, err := url.ParseRequestURI(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil
}

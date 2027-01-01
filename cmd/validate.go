/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"fmt"
	"os"

	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/spf13/cobra"
)

var (
	validateCmd = &cobra.Command{
		Use:   "validate",
		Short: "To validate dae config.",
		Run: func(cmd *cobra.Command, args []string) {
			if cfgFile == "" {
				fmt.Println("Argument \"--config\" or \"-c\" is required but not provided.")
				os.Exit(1)
			}
			// Read config from --config cfgFile.
			conf, _, err := readConfig(cfgFile)
			if err != nil {
				fmt.Println(err)
				os.Exit(1)
			}
			if err := validateConfig(conf); err != nil {
				fmt.Println(err)
				os.Exit(1)
			}
		},
	}
)

// validateConfig runs all consumer-side validations that config.New itself does
// not perform, shared between `dae validate` and the Control API config save
// validator.
func validateConfig(conf *config.Config) error {
	if err := validateFixedDomainTtl(conf); err != nil {
		return err
	}
	if err := validateDnsCachePolicy(conf); err != nil {
		return err
	}
	if err := control.ValidateOutboundGroupDAG(conf.Group); err != nil {
		return err
	}
	if err := control.ValidateTransportGlobals(&conf.Global); err != nil {
		return err
	}
	return validateApiConfig(conf)
}

// validateFixedDomainTtl dry-runs the only consumer-side parsing of the
// dns.fixed_domain_ttl section. ParseFixedDomainTtl executes in ControlPlane
// construction, not in config loading, so without this check `dae validate`
// exits 0 while the daemon fails at start on a bad TTL — breaking the
// invariant that a passing validate means a starting daemon.
// (Parity with dae main 5a5473d5.)
func validateFixedDomainTtl(conf *config.Config) error {
	_, err := control.ParseFixedDomainTtl(conf.Dns.FixedDomainTtl)
	return err
}

// validateDnsCachePolicy dry-runs the domain-set syntax of
// dns.no_optimistic_cache. Its geosite expansion needs the geo assets, which
// only exist at load time, so validate checks the part that a config file can
// get wrong on its own.
func validateDnsCachePolicy(conf *config.Config) error {
	_, err := dns.ParseNoOptimisticCache(conf.Dns.NoOptimisticCache)
	return err
}

// validateApiConfig rejects an api section that would silently not do what it says:
// a listen without a token (the server refuses to start) and a history directory with a
// non-positive step (the recorder would never sample). The daemon itself degrades
// instead of failing to boot -- losing the proxy because of a dashboard setting is worse
// -- so this check lives on the paths that write or verify a config.
func validateApiConfig(conf *config.Config) error {
	a := conf.Api
	if a.Listen != "" && a.Token == "" {
		return fmt.Errorf("api.listen requires api.token")
	}
	if a.MetricsHistoryDir != "" && a.MetricsHistoryStep <= 0 {
		return fmt.Errorf("api.metrics_history_dir requires a positive api.metrics_history_step (got %v)", a.MetricsHistoryStep)
	}
	return nil
}

func init() {
	rootCmd.AddCommand(validateCmd)

	validateCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "config file")
}

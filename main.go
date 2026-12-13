package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var file string
	var check bool
	cmd := &cobra.Command{
		Use:           "sniferry",
		Short:         "Route TLS and HTTP traffic by hostname",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if check {
				if _, err := loadConfig(file); err != nil {
					return err
				}
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "configuration valid")
				return err
			}
			reload := make(chan os.Signal, 1)
			signal.Notify(reload, syscall.SIGHUP)
			defer signal.Stop(reload)
			return serve(cmd.Context(), file, reload, net.Listen)
		},
	}
	cmd.Flags().StringVarP(&file, "config", "c", "config.yaml", "YAML configuration file")
	cmd.Flags().BoolVar(&check, "check", false, "validate the configuration and exit")
	if err := cmd.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

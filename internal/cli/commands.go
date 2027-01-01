package cli

import "github.com/spf13/cobra"

func NewRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:     "rdcli",
		Short:   "headless RustDesk client CLI",
		Version: version,
	}
	root.SetVersionTemplate("{{.Name}} {{.Version}}\n")
	registerCommonFlags(root)
	root.PersistentFlags().StringP("connect", "c", "", "machine ref (id, name, or tag)")

	root.AddCommand(
		newConnectCmd(),
		newDisconnectCmd(),
		newAuthCmd(),
		newConfigCmd(),
		newVersionCmd(),
		newPingCmd(),
		newTunnelCmd(),
		newLsCmd(),
		newCpCmd(),
		newShCmd(),
		newExecCmd(),
		newSessionCmd(),
		newJobCmd(),
		newDevicesCmd(),
		newTagCmd(),
		newImportGuiCmd(),
		newImportCmd(),
		newClipboardCmd(),
		newInfoCmd(),
		newDoctorCmd(),
		newStatusCmd(),
		newBenchCmd(),
		newMkdirCmd(),
		newRmCmd(),
		newRenameCmd(),
		newScreenshotCmd(),
	)
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	configureUsageErrors(root)
	for _, child := range root.Commands() {
		if child.Name() == "help" || child.Name() == "completion" {
			rejectTrustDeviceForTree(child)
		}
	}
	return root
}

func rejectTrustDeviceForTree(cmd *cobra.Command) {
	if cmd.RunE != nil {
		run := cmd.RunE
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			if err := rejectTrustDeviceFlag(cmd); err != nil {
				return err
			}
			return run(cmd, args)
		}
	} else if cmd.Run != nil {
		run := cmd.Run
		cmd.Run = nil
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			if err := rejectTrustDeviceFlag(cmd); err != nil {
				return err
			}
			run(cmd, args)
			return nil
		}
	}
	for _, child := range cmd.Commands() {
		rejectTrustDeviceForTree(child)
	}
}

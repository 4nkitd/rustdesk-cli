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
	return root
}

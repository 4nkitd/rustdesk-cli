package cli

import (
	"testing"
)

func TestLsCmdStructure(t *testing.T) {
	cmd := newLsCmd()
	if cmd.Name() != "ls" {
		t.Errorf("expected command name 'ls', got %q", cmd.Name())
	}
	if cmd.Use != "ls [<ref>] [remote_path]" {
		t.Errorf("unexpected usage: %q", cmd.Use)
	}
}

func TestCpCmdStructure(t *testing.T) {
	cmd := newCpCmd()
	if cmd.Name() != "cp" {
		t.Errorf("expected command name 'cp', got %q", cmd.Name())
	}
	if cmd.Use != "cp [<ref>] <src> <dst>" {
		t.Errorf("unexpected usage: %q", cmd.Use)
	}
	recFlag := cmd.Flags().Lookup("recursive")
	if recFlag == nil {
		t.Fatalf("expected --recursive flag on cp command")
	}
	if recFlag.Shorthand != "r" {
		t.Errorf("expected shorthand 'r', got %q", recFlag.Shorthand)
	}
}

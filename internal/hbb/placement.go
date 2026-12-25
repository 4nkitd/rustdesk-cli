package hbb

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

type TransferResult struct {
	Path         string `json:"path"`
	Type         string `json:"type"`
	Bytes        uint64 `json:"bytes"`
	Verification string `json:"verification"`
}

func (ft *FileTransfer) windowsPeer() bool {
	return strings.EqualFold(ft.conn.PeerInfo().GetPlatform(), "Windows")
}

func uploadName(name string, windows bool) error {
	if !utf8.ValidString(name) || ValidateRemoteNewName(name) != nil || strings.ContainsAny(name, "\r\n") {
		return fmt.Errorf("unsafe upload name %q", name)
	}
	if windows {
		stem, _, _ := strings.Cut(strings.ToUpper(name), ".")
		stem = strings.TrimRight(stem, " ")
		switch stem {
		case "CON", "AUX", "PRN", "NUL", "CONIN$", "CONOUT$":
			return errors.New("reserved Windows device name")
		}
		if (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && utf8.RuneCountInString(stem) == 4 && strings.Contains("0123456789¹²³", stem[3:]) {
			return errors.New("reserved Windows device name")
		}
		if strings.TrimRight(name, ". ") != name || strings.ContainsAny(name, `<>"|?*`) {
			return fmt.Errorf("ambiguous Windows name %q", name)
		}
	}
	return nil
}

func uploadPath(dst string, windows bool) (string, []string, bool, error) {
	if windows {
		dst = strings.ReplaceAll(dst, `\`, "/")
	}
	if dst == "" || strings.HasPrefix(dst, "//") || strings.Contains(dst, `\`) {
		return "", nil, false, errors.New("unsupported remote destination")
	}
	dir := strings.HasSuffix(dst, "/") || dst == "." || strings.HasSuffix(dst, "/.")
	root := "."
	if windows && len(dst) >= 3 && dst[1:3] == ":/" && strings.Contains("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", dst[:1]) {
		root, dst = dst[:3], dst[3:]
	} else if strings.HasPrefix(dst, "/") {
		if windows {
			return "", nil, false, errors.New("use a drive-qualified Windows destination")
		}
		root, dst = "/", dst[1:]
	}
	var parts []string
	for _, s := range strings.Split(dst, "/") {
		if s == "" || s == "." {
			continue
		}
		if err := uploadName(s, windows); err != nil {
			return "", nil, false, err
		}
		parts = append(parts, s)
	}
	return root, parts, dir, nil
}

func (ft *FileTransfer) pathKey(s string) string {
	if ft.windowsPeer() {
		return strings.ToUpper(s)
	}
	return s
}

type uploadListing map[string]*pb.FileEntry

func (ft *FileTransfer) listUpload(dir string) (uploadListing, error) {
	d, err := ft.readDir(dir, true)
	if err != nil {
		return nil, fmt.Errorf("cannot confirm directory %q: %w", dir, err)
	}
	if d.GetId() != 0 || !sameRemoteDirectory(dir, d.GetPath(), ft.conn.PeerInfo().GetPlatform()) {
		return nil, fmt.Errorf("unmatched directory response for %q", dir)
	}
	out := uploadListing{}
	for _, e := range d.GetEntries() {
		k := ft.pathKey(e.GetName())
		if out[k] != nil || k == "" {
			return nil, fmt.Errorf("ambiguous directory listing for %q", dir)
		}
		out[k] = e
	}
	return out, nil
}

func (ft *FileTransfer) childDirectory(parent string, entries uploadListing, name string) (string, uploadListing, error) {
	dir := path.Join(parent, name)
	if e := entries[ft.pathKey(name)]; e == nil {
		if err := ft.Mkdir(dir); err != nil {
			return "", nil, fmt.Errorf("create %q: %w", dir, err)
		}
	} else if e.GetEntryType() != pb.FileType_Dir || e.GetName() != name {
		return "", nil, fmt.Errorf("directory conflict at %q", dir)
	}
	list, err := ft.listUpload(dir)
	return dir, list, err
}

func (ft *FileTransfer) prepareUpload(dst string, jobs []job) error {
	windows := ft.windowsPeer()
	root, parts, dir, err := uploadPath(dst, windows)
	if err != nil {
		return err
	}
	// Login generates its own unnumbered listing, possibly for a fallback directory.
	if !ft.loginListingConsumed {
		if err := ft.beginFileOperation(); err != nil {
			return err
		}
		_, err = ft.waitFileDirectory()
		ft.conn.sc.SetDeadline(time.Time{})
		if err != nil {
			return fmt.Errorf("initial directory listing: %w", err)
		}
		ft.loginListingConsumed = true
	}
	entries, err := ft.listUpload(root)
	if err != nil {
		return err
	}
	for i, s := range parts {
		e := entries[ft.pathKey(s)]
		if i == len(parts)-1 && jobs[0].single && !dir && (e == nil || e.GetEntryType() != pb.FileType_Dir) {
			jobs[0].files[0].Name = s
			break
		}
		root, entries, err = ft.childDirectory(root, entries, s)
		if err != nil {
			return err
		}
	}
	var budget transferListBudget
	seen := map[string]bool{}
	reserve := func(p string) error {
		k := ft.pathKey(p)
		if seen[k] {
			return fmt.Errorf("overlapping upload target %q", p)
		}
		seen[k] = true
		return budget.addPath(p)
	}
	for i := range jobs {
		j := &jobs[i]
		j.remotePath = root
		list := entries
		if j.localPath != "." {
			rel := filepath.ToSlash(j.localPath)
			name := path.Base(rel)
			if err := uploadName(name, windows); err != nil {
				return err
			}
			parent := root
			if path.Dir(rel) != "." {
				parent = path.Join(root, path.Dir(rel))
			}
			if err := reserve(path.Join(parent, name)); err != nil {
				return err
			}
			parentList, err := ft.listUpload(parent)
			if err != nil {
				return err
			}
			j.remotePath, list, err = ft.childDirectory(parent, parentList, name)
			if err != nil {
				return err
			}
		}
		for _, f := range j.files {
			if err := uploadName(f.Name, windows); err != nil {
				return err
			}
			if err := ft.checkUploadEntry(list, j.remotePath, f, false); err != nil {
				return err
			}
			for _, suffix := range []string{"", ".download", ".digest"} {
				if err := reserve(path.Join(j.remotePath, f.Name+suffix)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (ft *FileTransfer) checkUploadEntry(list uploadListing, dir string, f *pb.FileEntry, final bool) error {
	key := ft.pathKey(f.Name)
	p := path.Join(dir, f.Name)
	if list[key+ft.pathKey(".download")] != nil || list[key+ft.pathKey(".digest")] != nil {
		return fmt.Errorf("staging conflict or incomplete placement for %q", p)
	}
	e := list[key]
	if e != nil && (e.GetEntryType() != pb.FileType_File || e.GetName() != f.Name) {
		return fmt.Errorf("not an unambiguous regular file: %q", p)
	}
	if final && (e == nil || e.GetSize() != f.GetSize()) {
		return fmt.Errorf("final file missing or wrong size: %q", p)
	}
	return nil
}

func (ft *FileTransfer) checkPlacement(j job) error {
	list, err := ft.listUpload(j.remotePath)
	if err != nil {
		return err
	}
	for i, f := range j.files {
		if err := ft.checkUploadEntry(list, j.remotePath, f, true); err != nil {
			return err
		}
		r := TransferResult{Path: path.Join(j.remotePath, f.Name), Type: "file", Bytes: f.Size, Verification: "type_size"}
		if ft.policy.Verify {
			if err := ft.verifyReadback(r.Path, r.Bytes, j.hashes[i]); err != nil {
				return err
			}
			r.Verification = "sha256_readback"
		}
		ft.Results = append(ft.Results, r)
	}
	return nil
}

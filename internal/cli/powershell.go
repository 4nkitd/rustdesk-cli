package cli

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Only fixed bootstrap code goes through the interactive line editor. The
// second write is data, checked before starting the non-interactive child.
const psRunner = `& {
$ErrorActionPreference='Stop';$file=$null;$seq=0;$code=$null;
try {
[Console]::WriteLine();[Console]::WriteLine($tag+'ready!');
$data=[Text.StringBuilder]::new();
while($data.Length -lt $length){$part=[Console]::ReadLine();if($null -eq $part){throw 'input'};[void]$data.Append($part)};
$raw=[Convert]::FromBase64String($data.ToString());
if([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($raw)).Replace('-','') -ne $digest){throw 'checksum'};
$j=ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($raw));
$p=[Diagnostics.Process]::new();$s=$p.StartInfo;
$s.FileName=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName;
$s.UseShellExecute=$false;$s.RedirectStandardOutput=$true;$s.RedirectStandardError=$true;$s.RedirectStandardInput=$true;
$wd=Get-Item -LiteralPath . -Force;if($j.Options.HasDir){$wd=Get-Item -LiteralPath $j.Options.Dir -Force -ErrorAction Stop};
if($wd -isnot [IO.DirectoryInfo]){throw 'directory'};$s.WorkingDirectory=$wd.FullName;
foreach($pair in $j.Options.Env){$s.EnvironmentVariables[$pair.Key]=$pair.Value.Substring(1)};
$body=$j.Command;
if($j.Options.Interpreter -eq 'powershell'){
$path=[IO.Path]::Combine([IO.Path]::GetTempPath(),[guid]::NewGuid().ToString('N')+'.ps1');
$fs=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);$file=$path;
try{$bytes=[Text.Encoding]::UTF8.GetBytes(([char]0xfeff).ToString()+$body.TrimStart([char]0xfeff));$fs.Write($bytes,0,$bytes.Length)}finally{$fs.Dispose()};
if([Convert]::ToBase64String([IO.File]::ReadAllBytes($file)) -cne [Convert]::ToBase64String($bytes)){throw 'script'};
$body='&';foreach($a in (@('='+$file)+@($j.Options.Args))){if($null -ne $a){$body+=' ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('''+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($a.Substring(1)))+''')))'}};
};
$source='$ErrorActionPreference=''Stop'';if($PSStyle){$PSStyle.OutputRendering=''PlainText''};[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);'+[Environment]::NewLine+$body+[Environment]::NewLine+'if (!$?) {if ($LASTEXITCODE) {exit $LASTEXITCODE};exit 1}';
$s.Arguments='-NoLogo -NoProfile -NonInteractive -Command "'+($source -replace '(\\*)"','$1$1\"')+'"';
if($s.Arguments.Length -gt 31000){throw 'command length'};
$inputBytes=[Convert]::FromBase64String([string]$j.Options.Stdin);
$savedEncoding=[Console]::InputEncoding;
try{[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);if(!$p.Start()){throw 'start'}}finally{[Console]::InputEncoding=$savedEncoding};
$streams=@($p.StandardOutput.BaseStream,$p.StandardError.BaseStream);
$buffers=@{};$reads=@{};foreach($i in 0,1){$buffers[$i]=[byte[]]::new(30);$reads[$i]=$streams[$i].ReadAsync($buffers[$i],0,30)};
$writer=$p.StandardInput.BaseStream;$sending=$writer.WriteAsync($inputBytes,0,$inputBytes.Length);
while($reads.Count -or $sending){
if($sending -and $sending.IsCompleted){[void]$sending.GetAwaiter().GetResult();$writer.Close();$sending=$null};
foreach($i in 0,1){if($reads.ContainsKey($i) -and $reads[$i].IsCompleted){
$n=$reads[$i].GetAwaiter().GetResult();if(!$n){$reads.Remove($i);continue};
[Console]::WriteLine($tag+$seq+':'+[Convert]::ToBase64String($buffers[$i],0,$n)+'!');$seq++;
$reads[$i]=$streams[$i].ReadAsync($buffers[$i],0,30)
}};
if(!$reads[0].IsCompleted -and !$reads[1].IsCompleted){[Threading.Thread]::Sleep(2)}
};
$p.WaitForExit();$code=$p.ExitCode
} catch {$code=$null} finally {
if($file){try{[IO.File]::Delete($file)}catch{$code=$null}};
if($null -ne $p){$p.Dispose()};
if($null -eq $code){[Console]::WriteLine($tag+'error!')}else{[Console]::WriteLine($tag+'exit:'+$seq+':'+$code+'!')}
}
}`

func psRequest(cmd string, opts shCommandOptions, tag string) (string, string, error) {
	if !utf8.ValidString(cmd) || len(cmd) > 64<<10 || opts.Interpreter == "" && len(cmd) > 14000 {
		return "", "", usageErrorf("Windows command must be UTF-8 and at most 14000 bytes; use --script for longer scripts")
	}
	for _, e := range opts.Env {
		if strings.EqualFold(e.Key, "PSExecutionPolicyPreference") {
			return "", "", usageErrorf("cannot override execution policy")
		}
	}
	// PowerShell 7 turns JSON strings that look like a date and time into dates.
	// The prefix, which the runner strips, keeps them text.
	opts.Env = slices.Clone(opts.Env)
	for i := range opts.Env {
		opts.Env[i].Value = "=" + opts.Env[i].Value
	}
	opts.Args = slices.Clone(opts.Args)
	for i := range opts.Args {
		opts.Args[i] = "=" + opts.Args[i]
	}
	data, err := json.Marshal(struct {
		Command string
		Options shCommandOptions
	}{cmd, opts})
	if err != nil {
		return "", "", err
	}
	encoded := base64.StdEncoding.EncodeToString(data)
	prefix := fmt.Sprintf("$tag='%s';$length=%d;$digest='%X';", tag, len(encoded), sha256.Sum256(data))
	runner := strings.Replace(strings.ReplaceAll(psRunner, "\n", " "), "& {", "& { "+prefix, 1)
	return runner, consoleLines(encoded), nil
}

// consoleLines splits text for [Console]::ReadLine. A Windows 10 console cuts a
// line at the size of the reader's buffer: 256 characters including the line
// break in Windows PowerShell.
func consoleLines(text string) string {
	const width = 240
	var lines strings.Builder
	for i := 0; i < len(text); i += width {
		lines.WriteString(text[i:min(i+width, len(text))])
		lines.WriteByte('\r')
	}
	return lines.String()
}

// psLoader sends the runner in several lines. It is too long for the prompt of
// PowerShell 7, whose buffer has 1024 characters.
func psLoader(runner string) string {
	return fmt.Sprintf("$r='';while($r.Length -lt %d -and $null -ne ($l=[Console]::ReadLine())){$r+=$l};& ([scriptblock]::Create($r))\r", len(runner)) + consoleLines(runner)
}

var cursorMove = regexp.MustCompile(`\x1b\[[0-9;]*H`)

var consoleEscape = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))`)

func executePowerShell(ts io.ReadWriter, out io.Writer, command string, opts shCommandOptions) error {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tag := fmt.Sprintf("rd%x:", nonce)
	runner, payload, err := psRequest(command, opts, tag)
	if err != nil {
		return err
	}
	// PSReadLine discards input already queued when it is removed: wait before sending the runner.
	bootstrap := "if (Get-Module PSReadLine) { Remove-Module PSReadLine }; [Console]::WriteLine(); [Console]::WriteLine('" + tag + "'+'boot!')\r"
	if n, err := io.WriteString(ts, bootstrap); err != nil {
		return err
	} else if n != len(bootstrap) {
		return io.ErrShortWrite
	}
	return readPowerShell(ts, out, tag, psLoader(runner), payload)
}

func readPowerShell(ts io.ReadWriter, out io.Writer, tag, runner, payload string) error {
	reader := bufio.NewReaderSize(ts, 8192)
	ready := false
	seq := 0
	for {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return fmt.Errorf("PowerShell ended before completion was confirmed: %w", err)
		}
		// ConPTY may move the cursor to a new row instead of sending a newline.
		for _, segment := range cursorMove.Split(string(line), -1) {
			text := strings.TrimSpace(consoleEscape.ReplaceAllString(segment, ""))
			if !strings.HasPrefix(text, tag) || !strings.HasSuffix(text, "!") {
				continue
			}
			frame := text[len(tag) : len(text)-1]
			if !ready {
				if frame == "boot" {
					if n, err := io.WriteString(ts, runner); err != nil {
						return err
					} else if n != len(runner) {
						return io.ErrShortWrite
					}
					continue
				}
				if frame != "ready" {
					continue
				}
				ready = true
				if n, err := io.WriteString(ts, payload); err != nil {
					return err
				} else if n != len(payload) {
					return io.ErrShortWrite
				}
				continue
			}
			if frame == "error" {
				return errors.New("PowerShell setup, execution or cleanup failed; command outcome unknown")
			}
			if status, ok := strings.CutPrefix(frame, "exit:"+strconv.Itoa(seq)+":"); ok {
				code, err := strconv.ParseInt(status, 10, 32)
				if err != nil || strconv.FormatInt(code, 10) != status {
					return errors.New("invalid PowerShell exit status")
				}
				if code != 0 {
					return &CommandExitError{Code: int(code)}
				}
				return nil
			}
			b, ok := strings.CutPrefix(frame, strconv.Itoa(seq)+":")
			if !ok {
				return errors.New("missing or unexpected PowerShell output frame")
			}
			data, err := base64.StdEncoding.Strict().DecodeString(b)
			if err != nil || len(data) == 0 || len(data) > 30 {
				return errors.New("invalid PowerShell output frame")
			}
			if n, err := out.Write(data); err != nil {
				return err
			} else if n != len(data) {
				return io.ErrShortWrite
			}
			seq++
		}
	}
}

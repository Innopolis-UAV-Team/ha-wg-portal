//go:build windows

package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wireguardInstaller = "https://download.wireguard.com/windows-client/wireguard-installer.exe"
	wireguardSigner    = "WireGuard LLC"
)

// ensureWireGuard installs WireGuard for Windows if it is missing: its official bootstrapper, checked by its
// Authenticode signature, fetches and verifies the MSI itself.
func ensureWireGuard() error {
	wg := filepath.Join(os.Getenv("ProgramFiles"), "WireGuard", "wireguard.exe")
	if _, err := os.Stat(wg); err == nil {
		return nil
	}
	dir, err := os.MkdirTemp("", "wgp-client-setup") // a fresh folder, unguessable name: others cannot plant the file
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "wireguard-installer.exe")
	if err := download(wireguardInstaller, path); err != nil {
		return fmt.Errorf("download WireGuard for Windows: %w", err)
	}
	if err := verifySigner(path, wireguardSigner); err != nil {
		return fmt.Errorf("%s: %w", wireguardInstaller, err)
	}
	if out, err := exec.Command(path).CombinedOutput(); err != nil {
		return fmt.Errorf("WireGuard installer: %w: %s", err, out)
	}
	if _, err := os.Stat(wg); err != nil {
		return fmt.Errorf("WireGuard for Windows is still missing after its installer ran: %w", err)
	}
	return nil
}

func download(url, path string) error {
	c := http.Client{Timeout: 5 * time.Minute}
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.LimitReader(resp.Body, 64<<20))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

var cryptMsgGetParam = windows.NewLazySystemDLL("crypt32.dll").NewProc("CryptMsgGetParam")

// verifySigner checks that path carries a valid Authenticode signature (chain and revocation) whose signer's name
// is want. The signer is the certificate the signature names, not any certificate in its bag.
func verifySigner(path, want string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	file := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	data := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_WHOLECHAIN,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&file),
	}
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	if err != nil {
		return fmt.Errorf("no valid signature: %w", err)
	}

	var encoding, content, format uint32
	var store, msg windows.Handle
	if err := windows.CryptQueryObject(windows.CERT_QUERY_OBJECT_FILE, unsafe.Pointer(p),
		windows.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, windows.CERT_QUERY_FORMAT_FLAG_BINARY, 0,
		&encoding, &content, &format, &store, &msg, nil); err != nil {
		return fmt.Errorf("read the signature: %w", err)
	}
	defer windows.CertCloseStore(store, 0)
	defer windows.NewLazySystemDLL("crypt32.dll").NewProc("CryptMsgClose").Call(uintptr(msg))
	const signerCertInfo = 7 // CMSG_SIGNER_CERT_INFO_PARAM
	var n uint32
	if r, _, err := cryptMsgGetParam.Call(uintptr(msg), signerCertInfo, 0, 0, uintptr(unsafe.Pointer(&n))); r == 0 {
		return fmt.Errorf("signer: %w", err)
	}
	buf := make([]byte, n)
	if r, _, err := cryptMsgGetParam.Call(uintptr(msg), signerCertInfo, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))); r == 0 {
		return fmt.Errorf("signer: %w", err)
	}
	cert, err := windows.CertFindCertificateInStore(store, windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, 0,
		windows.CERT_FIND_SUBJECT_CERT, unsafe.Pointer(&buf[0]), nil)
	if err != nil {
		return fmt.Errorf("signer certificate: %w", err)
	}
	defer windows.CertFreeCertificateContext(cert)
	name := make([]uint16, 256)
	windows.CertGetNameString(cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &name[0], uint32(len(name)))
	if got := windows.UTF16ToString(name); got != want {
		return fmt.Errorf("signed by %q, not %q", got, want)
	}
	return nil
}

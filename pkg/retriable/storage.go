package retriable

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"cmp"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	jose "github.com/go-jose/go-jose/v4"
)

const (
	authTokenFileName                 = ".auth_token"
	credentialsFolderMode os.FileMode = 0700
	credentialFileMode    os.FileMode = 0600
)

// Storage is a folder holding the client's credentials: the access token
// in ".auth_token" (0600) and DPoP private keys in "<thumbprint>.jwk",
// plus arbitrary JSON/YAML documents via Marshal/Unmarshal.
type Storage struct {
	folder string
}

// NewStorage returns a Storage rooted at baseFolder; a leading "~" (alone
// or followed by a path separator) is expanded to the home directory
// ($HOME, else the current user's home from the user database), and the
// folder is used as is when neither is known.
// "~user" and environment variables are not expanded.
// An empty folder uses the working directory.
// A missing folder is created lazily on write with mode 0700; the mode of an
// existing folder is not changed.
func NewStorage(baseFolder string) *Storage {
	folder, err := expandHome(baseFolder)
	if err != nil {
		logger.KV(xlog.ERROR, "baseFolder", baseFolder, "err", err.Error())
		// fallback
		folder = baseFolder
	}
	return &Storage{folder: folder}
}

// expandHome replaces a leading "~" (alone or followed by a path
// separator) with the home directory.
func expandHome(folder string) (string, error) {
	if folder != "~" && !strings.HasPrefix(folder, "~/") &&
		!strings.HasPrefix(folder, "~"+string(os.PathSeparator)) {
		return folder, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		u, uerr := user.Current()
		if uerr != nil || u.HomeDir == "" {
			return "", errors.WithMessage(err, "unable to expand home folder")
		}
		home = u.HomeDir
	}
	return filepath.Join(home, folder[1:]), nil
}

// Clean removes the whole storage folder, including tokens and keys.
// Errors are ignored.
func (c *Storage) Clean() {
	os.RemoveAll(c.folder)
}

// Folder returns the storage folder path.
func (c *Storage) Folder() string {
	return c.folder
}

// Unmarshal decodes the JSON (".json") or YAML file, relative to the
// storage folder, into v.
func (c *Storage) Unmarshal(file string, v any) error {
	return configloader.Unmarshal(filepath.Join(c.folder, file), v)
}

// Marshal encodes v as JSON (".json" suffix) or YAML into file, relative
// to the storage folder. The folder must already exist.
func (c *Storage) Marshal(file string, v any) error {
	return configloader.Marshal(filepath.Join(c.folder, file), v)
}

// SaveAuthToken writes the raw token to the .auth_token file (mode 0600),
// creating the folder if needed, and returns the file location. An existing
// file or symlink is atomically replaced with a private regular file.
// The token can be an opaque string, or form encoded as
// access_token={token}&exp={unix_time}&dpop_jkt={jkt} (see ParseAuthToken).
// Only dpop_jkt selects DPoP authorization; token_type is ignored when parsed.
func (c *Storage) SaveAuthToken(token string) (string, error) {
	location := filepath.Join(c.folder, authTokenFileName)
	if err := c.ensurePrivateFolder(); err != nil {
		return location, err
	}
	if err := c.writePrivateFile(location, []byte(token)); err != nil {
		return location, errors.WithMessage(err, "unable to store token")
	}
	return location, nil
}

// LoadKey loads the DPoP private key stored as "<label>.jwk" (label is
// normally the key thumbprint) and returns the key and its file path.
func (c *Storage) LoadKey(label string) (*jose.JSONWebKey, string, error) {
	path := filepath.Join(c.folder, label+".jwk")
	return dpop.LoadKey(path)
}

// SaveKey writes the DPoP private key to "<thumbprint>.jwk" in the storage
// folder (created with mode 0700 if needed) and returns the file path.
// An existing file or symlink is atomically replaced with a private regular file.
func (c *Storage) SaveKey(k *jose.JSONWebKey) (string, error) {
	if k == nil {
		return "", errors.New("key is nil")
	}
	if err := c.ensurePrivateFolder(); err != nil {
		return "", err
	}
	thumbprint, err := dpop.Thumbprint(k)
	if err != nil {
		return "", errors.WithMessage(err, "unable to compute key thumbprint")
	}
	data, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return "", errors.WithMessage(err, "unable to encode key")
	}
	location := filepath.Join(c.folder, thumbprint+".jwk")
	if err := c.writePrivateFile(location, data); err != nil {
		return "", errors.WithMessage(err, "unable to store key")
	}
	return location, nil
}

func (c *Storage) writePrivateFile(location string, data []byte) (err error) {
	file, err := os.CreateTemp(c.folderForWrite(), ".credential-*")
	if err != nil {
		return errors.WithMessage(err, "unable to create temporary credential file")
	}
	temporaryPath := file.Name()
	defer func() {
		if file != nil {
			err = errors.Join(err, errors.WithMessage(file.Close(), "unable to close credential file"))
		}
		if temporaryPath != "" {
			if removeErr := os.Remove(temporaryPath); removeErr != nil {
				err = errors.Join(err, errors.WithMessage(removeErr, "unable to remove temporary credential file"))
			}
		}
	}()

	if err := file.Chmod(credentialFileMode); err != nil {
		return errors.WithMessage(err, "unable to secure credential file")
	}
	n, writeErr := file.Write(data)
	if writeErr != nil {
		return errors.WithMessage(writeErr, "unable to write credential file")
	}
	if n != len(data) {
		return errors.WithMessage(io.ErrShortWrite, "unable to write credential file")
	}
	if err := file.Sync(); err != nil {
		return errors.WithMessage(err, "unable to sync credential file")
	}
	if err := file.Close(); err != nil {
		file = nil
		return errors.WithMessage(err, "unable to close credential file")
	}
	file = nil
	if err := os.Rename(temporaryPath, location); err != nil {
		return errors.WithMessage(err, "unable to replace credential file")
	}
	temporaryPath = ""
	return nil
}

func (c *Storage) folderForWrite() string {
	return cmp.Or(c.folder, ".")
}

func (c *Storage) ensurePrivateFolder() error {
	folder := c.folderForWrite()
	info, err := os.Stat(folder)
	if err == nil {
		if !info.IsDir() {
			return errors.Errorf("credentials folder is not a directory: %s", folder)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return errors.Wrapf(err, "unable to inspect credentials folder %s", folder)
	}
	if err := os.MkdirAll(filepath.Dir(folder), credentialsFolderMode); err != nil {
		return errors.Wrapf(err, "unable to create credentials folder parent %s", folder)
	}
	if err := os.Mkdir(folder, credentialsFolderMode); err != nil {
		if errors.Is(err, os.ErrExist) {
			info, statErr := os.Stat(folder)
			if statErr != nil {
				return errors.Wrapf(statErr, "unable to inspect credentials folder %s", folder)
			}
			if info.IsDir() {
				return nil
			}
			return errors.Errorf("credentials folder is not a directory: %s", folder)
		}
		return errors.Wrapf(err, "unable to create credentials folder %s", folder)
	}
	if err := os.Chmod(folder, credentialsFolderMode); err != nil {
		return errors.Wrapf(err, "unable to secure credentials folder %s", folder)
	}
	return nil
}

// LoadAuthToken reads and parses the .auth_token file in the storage
// folder; see the package-level LoadAuthToken.
func (c *Storage) LoadAuthToken() (*AuthToken, string, error) {
	return LoadAuthToken(c.folder)
}

// LoadAuthToken reads and parses the ".auth_token" file in dir.
// It returns the token, the file location (also on error) and an error when
// the file is missing or malformed. Expiry is not checked; use AuthToken.Expired.
func LoadAuthToken(dir string) (*AuthToken, string, error) {
	file := filepath.Join(dir, ".auth_token")
	t, err := os.ReadFile(file)
	if err != nil {
		return nil, file, errors.WithMessage(err, "credentials not found")
	}
	return ParseAuthToken(string(t), file)
}

// AuthToken is a parsed access token as stored in .auth_token or an
// environment variable; see ParseAuthToken.
type AuthToken struct {
	// Raw is the original token string.
	Raw string
	// AccessToken is the value sent in the Authorization header.
	AccessToken string
	// RefreshToken is the optional refresh_token value.
	RefreshToken string
	// TokenType is the authorization scheme for an explicitly constructed token.
	// ParseAuthToken sets "Bearer" and ignores token_type; clients select DPoP
	// whenever DpopJkt is present, regardless of TokenType.
	TokenType string
	// DpopJkt is the thumbprint of the DPoP key bound to the token, if any;
	// it names the "<jkt>.jwk" file in Storage.
	DpopJkt string
	// Expires is the optional expiry time (from exp).
	Expires *time.Time
}

// Expired returns true if expiry is present on the token,
// and is behind the current time
func (t *AuthToken) Expired() bool {
	return t.Expires != nil && t.Expires.Before(time.Now())
}

// ParseAuthToken parses a token string. A value without "=" is an opaque
// Bearer access token; otherwise it is parsed as a query string with the
// keys access_token (or id_token, or token), refresh_token, dpop_jkt and
// exp (unix seconds). location is passed through for the caller's logging.
// Expiry is parsed but not validated.
func ParseAuthToken(rawToken, location string) (*AuthToken, string, error) {
	t := &AuthToken{
		Raw:         rawToken,
		TokenType:   "Bearer",
		AccessToken: rawToken,
	}
	if strings.Contains(rawToken, "=") {
		vals, err := url.ParseQuery(rawToken)
		if err != nil {
			return nil, location, errors.WithMessagef(err, "failed to parse token values")
		}
		t.AccessToken = cmp.Or(getValue(vals, "access_token"),
			getValue(vals, "id_token"),
			getValue(vals, "token"))
		t.RefreshToken = getValue(vals, "refresh_token")
		t.DpopJkt = getValue(vals, "dpop_jkt")

		exp := getValue(vals, "exp")
		if exp != "" {
			ux, err := strconv.ParseInt(exp, 10, 64)
			if err != nil {
				return nil, location, errors.WithMessagef(err, "invalid exp value")
			}
			expires := time.Unix(ux, 0)
			t.Expires = &expires
		}
	}

	return t, location, nil
}

// ListKeys returns the DPoP keys found in the storage folder (walked
// recursively, "*.jwk" files). Unreadable or unsupported keys are skipped
// and unreadable subfolders are skipped. A missing or unreadable root folder
// yields an empty list; the error is always nil.
func (c *Storage) ListKeys() ([]*KeyInfo, error) {
	list := []*KeyInfo{}

	// load from the folder
	err := filepath.Walk(c.folder, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			logger.KV(xlog.DEBUG, "path", path, "err", err.Error())
			if info != nil && info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if info.IsDir() || !strings.HasSuffix(info.Name(), ".jwk") {
			logger.KV(xlog.DEBUG, "skip", path)
			return nil
		}

		b, err := os.ReadFile(path)
		if err != nil {
			logger.KV(xlog.DEBUG, "skip", path, "err", err.Error())
			return nil
		}
		k := new(jose.JSONWebKey)
		err = json.Unmarshal(b, k)
		if err != nil {
			logger.KV(xlog.DEBUG, "skip", path, "err", err.Error())
			return nil
		}

		ki, err := NewKeyInfo(k)
		if err != nil {
			logger.KV(xlog.DEBUG, "skip", path, "err", err.Error())
			return nil
		}
		list = append(list, ki)
		return nil
	})
	if err != nil {
		logger.KV(xlog.DEBUG, "folder", c.folder, "err", err.Error())
		//return nil, err
	}

	return list, nil
}

// FIPS 204 parameter set numbers, which KeyInfo reports as the size of an
// ML-DSA key, as xpki's certutil.KeyInfo does.
const (
	mldsa44Size = 44
	mldsa65Size = 65
	mldsa87Size = 87
)

// KeyInfo describes a stored DPoP private key.
type KeyInfo struct {
	// KeySize is the modulus size (RSA) or curve size (ECDSA) in bits, or
	// the ML-DSA parameter set number (44, 65 or 87).
	KeySize int
	// Type is "RSA", "ECDSA" or "ML-DSA" (xpki's certutil.KeyType* values).
	Type string
	// Algo is the JWS algorithm matched to the key: RS256/384/512 by modulus
	// size, ES256/384/512 by curve, or ML-DSA-44/65/87 (RFC 9964) by
	// parameter set.
	Algo string
	// Thumbprint is the base64url SHA-256 JWK thumbprint (the dpop_jkt value).
	Thumbprint string
	// Key is the parsed JWK.
	Key *jose.JSONWebKey
}

// NewKeyInfo computes KeyInfo for an RSA, ECDSA or ML-DSA private JWK, the
// key types a DPoP proof can be signed with. A nil or invalid key (one that
// dpop.Thumbprint rejects, such as an RSA key without its private part or an
// uninitialized ML-DSA key) and other key types return an error.
func NewKeyInfo(k *jose.JSONWebKey) (*KeyInfo, error) {
	tp, err := dpop.Thumbprint(k)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to compute key thumbprint")
	}
	si := &KeyInfo{
		Key:        k,
		Thumbprint: tp,
	}

	switch typ := k.Key.(type) {
	case *rsa.PrivateKey:
		si.KeySize = typ.N.BitLen()
		si.Type = certutil.KeyTypeRSA
		switch {
		case si.KeySize >= 4096:
			si.Algo = string(jose.RS512)
		case si.KeySize >= 3072:
			si.Algo = string(jose.RS384)
		default:
			si.Algo = string(jose.RS256)
		}
	case *ecdsa.PrivateKey:
		si.Type = certutil.KeyTypeECDSA
		switch typ.Curve {
		case elliptic.P521():
			si.Algo = string(jose.ES512)
		case elliptic.P384():
			si.Algo = string(jose.ES384)
		default:
			si.Algo = string(jose.ES256)
		}
		si.KeySize = typ.Curve.Params().BitSize
	case *mldsa.PrivateKey:
		si.Type = certutil.KeyTypeMLDSA
		// crypto/mldsa has exactly three parameter sets
		switch typ.PublicKey().Parameters() {
		case mldsa.MLDSA44():
			si.KeySize, si.Algo = mldsa44Size, string(jose.MLDSA44)
		case mldsa.MLDSA65():
			si.KeySize, si.Algo = mldsa65Size, string(jose.MLDSA65)
		default:
			si.KeySize, si.Algo = mldsa87Size, string(jose.MLDSA87)
		}
	default:
		return nil, errors.Errorf("key not supported: %T", typ)
	}
	return si, nil
}

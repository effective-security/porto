package tlsconfig

import (
	"io/fs"
	"os"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
)

// FileReader returns the content of the file name, as os.ReadFile does. It
// is an alias, so that a configloader.FileReader of the module x is one too.
// The name is the one of the configuration. For a file that does not
// exist the error must match fs.ErrNotExist (errors.Is), which is how an
// OCSP staple that is not there is told from one that cannot be read. The
// reader must be safe for concurrent use: every reloader calls it from a
// goroutine of its own.
type FileReader = func(name string) ([]byte, error)

// Option changes how the functions of this package load files.
type Option func(*options)

type options struct {
	// reader is nil for os.ReadFile
	reader FileReader
}

// WithFileReader reads the certificate, the key, the CA files and the OCSP
// staple with reader in place of os.ReadFile, at each reload too. A service
// uses it to refuse what it does not want to read, such as a pipe, a device
// or a file that is too long, as the file is opened: a check of the name
// before the call does not see a file that is replaced after it.
//
// An error of the reader is returned, also for the staple, unless it matches
// fs.ErrNotExist. Without a reader, or with a nil one, a staple that cannot
// be read is ignored whatever the cause.
//
// The files are still expected on disk under their names: KeypairReloader
// takes the modification times of the certificate and the key with os.Stat,
// which does not open them. A pair that only reader has is loaded again once
// an hour or by Reload, and OnReload handlers do not run for it.
func WithFileReader(reader FileReader) Option {
	return func(o *options) {
		o.reader = reader
	}
}

func newOptions(opts []Option) options {
	var o options
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}

// readFile reads a file that is required.
func (o options) readFile(name string) ([]byte, error) {
	if o.reader != nil {
		return o.reader(name)
	}
	return os.ReadFile(name)
}

// readKeypairFile reads the certificate or the key; kind tells which one in an
// error of the reader, which may not name the file as that of os.ReadFile does.
func (o options) readKeypairFile(kind, name string) ([]byte, error) {
	data, err := o.readFile(name)
	if err != nil && o.reader != nil {
		return nil, errors.Wrapf(err, "unable to read %s file %s", kind, name)
	}
	return data, errors.WithStack(err)
}

// readStaple reads an OCSP staple, and returns nil when there is none.
func (o options) readStaple(name string) ([]byte, error) {
	staple, err := o.readFile(name)
	if err == nil {
		logger.KV(xlog.TRACE, "ocspfile", name)
		return staple, nil
	}
	if o.reader == nil || errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return nil, errors.Wrapf(err, "unable to read OCSP file %s", name)
}

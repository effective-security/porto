package testutils

import (
	"io/fs"
	"slices"
	"sync"

	"github.com/cockroachdb/errors"
)

// Files is a set of files in memory for a test of code that takes a reader
// of files. Its Read has the form of os.ReadFile and records the names it is
// asked for. The names need not exist on disk, so code that goes around the
// reader fails. Create it with NewFiles; it is safe for concurrent use.
type Files struct {
	mu      sync.Mutex
	content map[string][]byte
	errs    map[string]error
	names   []string
}

// NewFiles returns Files with the content per name.
func NewFiles(content map[string][]byte) *Files {
	f := &Files{
		content: make(map[string][]byte, len(content)),
		errs:    make(map[string]error),
	}
	for name, data := range content {
		f.content[name] = data
	}
	return f
}

// Read returns the content of name, the error that Fail set for it, or an
// error that wraps fs.ErrNotExist for a name that is not there.
func (f *Files) Read(name string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.names = append(f.names, name)
	if err := f.errs[name]; err != nil {
		return nil, err
	}
	data, ok := f.content[name]
	if !ok {
		return nil, errors.WithStack(&fs.PathError{
			Op:   "open",
			Path: name,
			Err:  fs.ErrNotExist,
		})
	}
	return slices.Clone(data), nil
}

// Set replaces the content of name and clears its error.
func (f *Files) Set(name string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.content[name] = data
	delete(f.errs, name)
}

// Fail makes Read return err for name; a nil err clears it.
func (f *Files) Fail(name string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errs[name] = err
}

// Names returns the distinct names that Read was asked for since the last
// call, sorted, and forgets them.
func (f *Files) Names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	names := f.names
	f.names = nil
	slices.Sort(names)
	return slices.Compact(names)
}

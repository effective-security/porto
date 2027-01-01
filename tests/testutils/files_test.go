package testutils_test

import (
	"io/fs"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/tests/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFiles(t *testing.T) {
	t.Parallel()

	files := testutils.NewFiles(map[string][]byte{"b": []byte("two")})

	data, err := files.Read("b")
	require.NoError(t, err)
	assert.Equal(t, "two", string(data))

	_, err = files.Read("a")
	require.ErrorIs(t, err, fs.ErrNotExist)
	_, _ = files.Read("b")

	assert.Equal(t, []string{"a", "b"}, files.Names())
	assert.Empty(t, files.Names(), "the names are forgotten")

	failed := errors.New("failed")
	files.Fail("b", failed)
	_, err = files.Read("b")
	require.ErrorIs(t, err, failed)

	files.Set("b", []byte("three"))
	data, err = files.Read("b")
	require.NoError(t, err)
	assert.Equal(t, "three", string(data))
}

package redisurl

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// secret is a part of a password, which no error may repeat.
const secret = "s3cret"

func TestParse(t *testing.T) {
	t.Parallel()

	options, err := Parse("rediss://user:pass@localhost:6380/3?pool_size=7")
	require.NoError(t, err)
	assert.Equal(t, "localhost:6380", options.Addr)
	assert.Equal(t, "user", options.Username)
	assert.Equal(t, "pass", options.Password)
	assert.Equal(t, 3, options.DB)
	assert.Equal(t, 7, options.PoolSize)
	assert.NotNil(t, options.TLSConfig)
}

// An error says what is refused and repeats nothing of the address: a
// password with an unescaped character ends up in any part of the URL.
func TestParseErrors(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		name   string
		server string
		err    string
	}{
		{
			name:   "empty",
			server: "",
			err:    "the scheme is not redis, rediss or unix",
		},
		{
			name:   "scheme",
			server: secret + "://localhost",
			err:    "the scheme is not redis, rediss or unix",
		},
		{
			name:   "password with a slash",
			server: "redis://user:" + secret + "/x@localhost:6379/0",
			err:    "it is not a valid URL",
		},
		{
			name:   "password with a percent sign",
			server: "redis://user:" + secret + "%zz@localhost:6379/0",
			err:    "it is not a valid URL",
		},
		{
			name:   "port",
			server: "redis://user:" + secret + "@localhost:" + secret,
			err:    "it is not a valid URL",
		},
		{
			name:   "numeric password with a slash",
			server: "redis://user:12/" + secret + "@localhost:6379",
			err:    "the database, which is the path or the option db, is not a number from 0",
		},
		{
			name:   "numeric password with two slashes",
			server: "redis://user:12/3/" + secret + "@localhost:6379",
			err:    "the database, which is the path or the option db, is not a number from 0",
		},
		{
			name:   "numeric password with a question mark",
			server: "redis://user:12?" + secret + "@localhost:6379",
			err:    "an option is not supported",
		},
		{
			name:   "option db",
			server: "redis://localhost?db=" + secret,
			err:    "the database, which is the path or the option db, is not a number from 0",
		},
		{
			name:   "option value",
			server: "redis://localhost?pool_size=" + secret,
			err:    "the value of the option pool_size is not valid",
		},
		{
			name:   "unix without a path",
			server: "unix://user:" + secret + "@",
			err:    "the path of the unix socket is empty",
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			options, err := Parse(tc.server)
			require.EqualError(t, err, "invalid redis address: "+tc.err)
			assert.Nil(t, options)
			assert.NotContains(t, fmt.Sprintf("%+v", err), secret, "the details of the error")
		})
	}
}

// Every option whose value go-redis parses is named in the error, so that an
// upgrade that words its errors in another way is noticed here.
func TestParseNamesOptions(t *testing.T) {
	t.Parallel()

	for _, name := range valueOptions {
		_, err := Parse("rediss://localhost?" + name + "=" + secret)
		assert.EqualError(t, err, "invalid redis address: the value of the option "+name+" is not valid")
	}
}

// A number that redis.NewClient panics on is refused, and the limits
// themselves are accepted.
func TestParseLimits(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		"max_active_conns",
		"max_idle_conns",
		"min_idle_conns",
		"pipeline_min_idle_conns",
		"pipeline_pool_size",
		"pool_size",
	} {
		server := "redis://127.0.0.1:1/0?" + name + "="
		_, err := Parse(server + "2147483647")
		assert.NoError(t, err, name)

		if strconv.IntSize == 32 {
			// redis.ParseURL refuses what an int does not hold
			_, err = Parse(server + "2147483648")
			assert.EqualError(t, err, "invalid redis address: the value of the option "+name+" is not valid")
			continue
		}
		for _, value := range []string{"2147483648", "9223372036854775807"} {
			options, err := redis.ParseURL(server + value)
			require.NoError(t, err)
			assert.Panics(t, func() { _ = redis.NewClient(options) }, "%s=%s: go-redis has no such limit", name, value)

			_, err = Parse(server + value)
			assert.EqualError(t, err, "invalid redis address: the value of the option "+name+" is out of range")
		}
	}

	if strconv.IntSize == 32 {
		return
	}
	_, err := Parse("redis://127.0.0.1:1/0?min_idle_conns=-2147483649")
	require.EqualError(t, err, "invalid redis address: the value of the option min_idle_conns is out of range")
}

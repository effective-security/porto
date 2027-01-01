package redisurl

import (
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/redis/go-redis/v9"
)

// The errors of redis.ParseURL, by how they begin. What follows is taken
// from the address.
const (
	errScheme   = "redis: invalid URL scheme: "
	errOption   = "redis: unexpected option: "
	errDatabase = "redis: invalid database number: "
	errPath     = "redis: invalid URL path: "
	errUnixPath = "redis: empty unix socket path"
)

// optionError matches the error of redis.ParseURL for the value of an option.
var optionError = regexp.MustCompile(`^redis: invalid ([a-z_]+) (?:number|duration|boolean): `)

// valueOptions are the options whose value redis.ParseURL parses. An error
// names an option only when it is one of these. skip_verify is an option of
// rediss only.
var valueOptions = []string{
	"auth_empty_password",
	"conn_max_idle_time",
	"conn_max_lifetime",
	"conn_max_lifetime_jitter",
	"conn_max_lifetime_reap_interval",
	"context_timeout_enabled",
	"dial_timeout",
	"dialer_retries",
	"dialer_retry_timeout",
	"disable_identity",
	"idle_timeout",
	"max_active_conns",
	"max_concurrent_dials",
	"max_conn_age",
	"max_idle_conns",
	"max_retries",
	"max_retry_backoff",
	"min_idle_conns",
	"min_retry_backoff",
	"pipeline_min_idle_conns",
	"pipeline_pool_size",
	"pipeline_read_buffer_size",
	"pipeline_write_buffer_size",
	"pool_fifo",
	"pool_size",
	"pool_timeout",
	"protocol",
	"read_buffer_size",
	"read_timeout",
	"skip_verify",
	"write_buffer_size",
	"write_timeout",
}

// Parse returns the options of the client for a redis://, rediss:// or
// unix:// URL, as redis.ParseURL does, and refuses the numbers that
// redis.NewClient panics on.
//
// An error says what is refused and repeats nothing of the address, which
// can have a password: when a password is not escaped as a URL needs, a part
// of it is parsed as the port, the path or an option, and the parsers repeat
// what they refuse. Their error is therefore not wrapped.
func Parse(server string) (*redis.Options, error) {
	options, err := redis.ParseURL(server)
	if err != nil {
		return nil, errors.Errorf("invalid redis address: %s", problem(err.Error()))
	}
	if name := outOfRange(options); name != "" {
		return nil, errors.Errorf("invalid redis address: the value of the option %s is out of range", name)
	}
	return options, nil
}

// problem describes the text of an error of redis.ParseURL.
func problem(text string) string {
	switch {
	case strings.HasPrefix(text, errScheme):
		return "the scheme is not redis, rediss or unix"
	case strings.HasPrefix(text, errOption):
		return "an option is not supported"
	case strings.HasPrefix(text, errDatabase), strings.HasPrefix(text, errPath):
		return "the database, which is the path or the option db, is not a number from 0"
	case text == errUnixPath:
		return "the path of the unix socket is empty"
	}
	if match := optionError.FindStringSubmatch(text); match != nil {
		if slices.Contains(valueOptions, match[1]) {
			return "the value of the option " + match[1] + " is not valid"
		}
		return "the value of an option is not valid"
	}
	return "it is not a valid URL"
}

// outOfRange returns the name of the first option that redis.NewClient cannot
// convert to an int32, for which it panics, or "". On a 32-bit platform it can
// panic for a smaller pool too, when it allocates it (P-115).
func outOfRange(options *redis.Options) string {
	limited := []struct {
		name  string
		value int
	}{
		{name: "pool_size", value: options.PoolSize},
		{name: "min_idle_conns", value: options.MinIdleConns},
		{name: "max_idle_conns", value: options.MaxIdleConns},
		{name: "max_active_conns", value: options.MaxActiveConns},
		{name: "pipeline_pool_size", value: options.PipelinePoolSize},
		{name: "pipeline_min_idle_conns", value: options.PipelineMinIdleConns},
	}
	for _, o := range limited {
		if o.value > math.MaxInt32 || o.value < math.MinInt32 {
			return o.name
		}
	}
	return ""
}

// Package redisurl parses the address of a Redis for pkg/cache and
// pkg/redisclient, which do not import each other.
//
//	options, err := redisurl.Parse("rediss://user:password@localhost:6380/0?pool_size=20")
//	if err != nil {
//		return err // repeats nothing of the address
//	}
//	client := redis.NewClient(options)
package redisurl

package common

import (
	"crypto/sha256"
	"strconv"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	redissessions "github.com/gin-contrib/sessions/redis"
	goredis "github.com/go-redis/redis/v8"
)

// sessionStoreKeyMaterial derives 32-byte keys for gorilla/redistore (auth + AES-256).
func sessionStoreKeyPair() (authKey, encKey []byte) {
	h := sha256.Sum256([]byte(SessionSecret))
	enc := sha256.Sum256(append([]byte("newapi-sess-enc:v1|"), []byte(SessionSecret)...))
	return h[:], enc[:]
}

// NewGinSessionStore selects Redis-backed session storage when Redis is enabled, otherwise cookie store.
func NewGinSessionStore() (sessions.Store, error) {
	if !RedisEnabled || RDB == nil {
		SysLog("session store: cookie (Redis unavailable; set REDIS_CONN_STRING or unset REDIS_DISABLED)")
		store := cookie.NewStore([]byte(SessionSecret))
		return store, nil
	}
	opt, err := goredis.ParseURL(RedisConnString)
	if err != nil {
		return nil, err
	}
	authKey, encKey := sessionStoreKeyPair()
	size := GetEnvOrDefault("SESSION_REDIS_POOL_SIZE", 10)
	store, err := redissessions.NewStoreWithDB(
		size,
		"tcp",
		opt.Addr,
		opt.Password,
		strconv.Itoa(opt.DB),
		authKey,
		encKey,
	)
	if err != nil {
		return nil, err
	}
	if err := redissessions.SetKeyPrefix(store, "newapi:sess:"); err != nil {
		return nil, err
	}
	SysLog("session store: Redis (prefix newapi:sess:)")
	return store, nil
}

package hookeep

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

const (
	defaultMaxBodyBytes  = 1 << 20
	defaultMaxConcurrent = 100
	defaultReadTimeout   = 10 * time.Second
)

// Config holds the settings shared by every source. The zero value is usable.
type Config struct {
	// Logger defaults to slog.Default(). Secrets, payloads and the text of your
	// errors are never logged.
	Logger *slog.Logger

	// MaxBodyBytes limits the request body, 1 MiB by default. A source can
	// override it.
	MaxBodyBytes int64

	// MaxConcurrent limits how many webhooks each source handles at once, 100 by
	// default. The rest get a 503.
	MaxConcurrent int

	// ReadTimeout limits how long a client may take to send the body, 10 seconds
	// by default. A shorter ReadTimeout on your [net/http.Server] wins.
	ReadTimeout time.Duration

	// Observe is called after each response, for metrics. It must be quick and
	// safe for concurrent use.
	Observe func(ctx context.Context, result Result)
}

// Keeper owns the settings shared by a set of sources. Create one with [New].
type Keeper struct {
	logger        *slog.Logger
	maxBodyBytes  int64
	maxConcurrent int
	readTimeout   time.Duration
	warnNoTimeout sync.Once
	observe       func(context.Context, Result)

	mu    sync.Mutex
	names map[string]bool
}

// New returns a Keeper, or an error if the configuration is invalid.
func New(config Config) (*Keeper, error) {
	if config.MaxBodyBytes < 0 {
		return nil, errors.New("hookeep: MaxBodyBytes is negative")
	}
	if config.MaxConcurrent < 0 {
		return nil, errors.New("hookeep: MaxConcurrent is negative")
	}
	if config.ReadTimeout < 0 {
		return nil, errors.New("hookeep: ReadTimeout is negative")
	}
	return &Keeper{
		logger:        cmp.Or(config.Logger, slog.Default()),
		maxBodyBytes:  cmp.Or(config.MaxBodyBytes, defaultMaxBodyBytes),
		maxConcurrent: cmp.Or(config.MaxConcurrent, defaultMaxConcurrent),
		readTimeout:   cmp.Or(config.ReadTimeout, defaultReadTimeout),
		observe:       config.Observe,
		names:         make(map[string]bool),
	}, nil
}

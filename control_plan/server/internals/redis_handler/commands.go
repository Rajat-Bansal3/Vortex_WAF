package redisHandler

import (
	"context"
	"fmt"

	"github.com/go-redis/redis/v8"
)

type Handler struct {
    Redis *redis.Client
}

func NewHandler(rdb *redis.Client) *Handler {
    return &Handler{Redis: rdb}
}

func (h *Handler) SetValue(set string, key string, value string) error {
    ctx := context.Background()

    _ , err := h.Redis.HSet(ctx, set, key, value).Result()
    if err != nil {
        return err
    }
        _ = h.Redis.Publish(ctx, set, fmt.Sprintf("SET %s", key))

    return nil
}

func (h *Handler) GetValue(set string, key string) (string, error) {
    ctx := context.Background()
    value, err := h.Redis.HGet(ctx, set, key).Result()
    
    if err == redis.Nil {
        return "", fmt.Errorf("key %s in set %s does not exist", key, set)
    } else if err != nil {
        return "", fmt.Errorf("error fetching key %s: %v", key, err)
    }
    return value, nil
}

func (h *Handler) GetAllValues(set string) (map[string]string, error) {
    ctx := context.Background()
    value, err := h.Redis.HGetAll(ctx, set).Result()
    
    if err != nil {
        return nil, fmt.Errorf("error fetching set %s: %v", set, err)
    }
    return value, nil
}
func (h *Handler) UpdateValue(set string, key string, value string) error {
	ctx := context.Background()

	exists, err := h.Redis.HExists(ctx, set, key).Result()
	if err != nil {
		return err
	}

	if !exists {
		return fmt.Errorf("field %s does not exist in hash %s", key, set)
	}

	if err := h.Redis.HSet(ctx, set, key, value).Err(); err != nil {
		return err
	}

	_ = h.Redis.Publish(ctx, set, fmt.Sprintf("UPDATE %s", key))

	return nil
}
func (h *Handler) DeleteValue(set string, key string) error {
	ctx := context.Background()

	isDeleted, err := h.Redis.HDel(ctx, set, key).Result()
	if err != nil {
		return fmt.Errorf("error deleting key %s from hash %s: %v", key, set, err)
	}

	if isDeleted == 0 {
		return fmt.Errorf("field %s does not exist in hash %s", key, set)
	}

    h.Redis.Publish(ctx , set , fmt.Sprintf("DEL %s",key))

	return nil
}

func (h *Handler) SetNewPatterns(set string, patterns []interface{}) error {
	ctx := context.Background()

	pipe := h.Redis.TxPipeline()

	pipe.Del(ctx, set)

	if len(patterns) > 0 {
		pipe.RPush(ctx, set, patterns...)
	}

	if _, err := pipe.Exec(ctx); err != nil {
		return err
	}

	_ = h.Redis.Publish(ctx, set, "SET_ALL")

	return nil
}
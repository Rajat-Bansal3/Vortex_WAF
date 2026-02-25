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
    return h.Redis.HSet(ctx, set, key, value).Err()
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
func (h *Handler) DeleteValue(set, key string) error {
	ctx := context.Background()

	isDeleted, err := h.Redis.HDel(ctx, set, key).Result()
	if err != nil {
		return fmt.Errorf("error deleting key %s from hash %s: %v", key, set, err)
	}

	if isDeleted == 0 {
		return fmt.Errorf("field %s does not exist in hash %s", key, set)
	}

	return nil
}
//go:build !windows

package main

import "context"

func asService(func(ctx context.Context) (int, error)) (bool, int, error) { return false, 0, nil }

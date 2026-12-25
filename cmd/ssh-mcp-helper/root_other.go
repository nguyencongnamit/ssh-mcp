//go:build !linux

package main

import "errors"

func rootReport([]string) error { return errors.New("the root helper runs on Linux only") }
func rootReportConn() error     { return errors.New("the root helper runs on Linux only") }

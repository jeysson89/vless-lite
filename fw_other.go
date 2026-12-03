//go:build !linux

package main

// fwExemptHost is a no-op outside Linux: the transparent proxy rules only
// exist on OpenWrt.
func fwExemptHost(string) {}

// setFWUpstream is a no-op outside Linux.
func setFWUpstream(string) {}

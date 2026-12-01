package main

import "testing"

func TestParseRealityGRPC(t *testing.T) {
	link := "vless://11111111-2222-4333-8444-555555555555@example.com:64497" +
		"?fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&security=reality" +
		"&serviceName=grpc&sid=0123456789abcdef&sni=example.com&type=grpc#NL"
	c, err := parseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if c.Type != "grpc" || c.Security != "reality" || c.ServiceName != "grpc" {
		t.Fatalf("unexpected config: %+v", c)
	}
	if got := grpcPath(c.ServiceName); got != "/grpc/Tun" {
		t.Fatalf("grpcPath = %q", got)
	}
}

func TestParseRealityWSRejected(t *testing.T) {
	link := "vless://11111111-2222-4333-8444-555555555555@host.example:443" +
		"?pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&security=reality&type=ws&path=%2Fws"
	if _, err := parseLink(link); err == nil {
		t.Fatal("expected reality+ws to be rejected")
	}
}

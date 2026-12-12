package testprofile

import "testing"

func TestProfilesAcceptPublicHostnamesAndAddresses(t *testing.T) {
 for _,host:=range []string{"radsec.example.net","8.8.8.8","2001:4860:4860::8888"} {
  p:=dummy();p.Host=host
  if err:=Validate(p);err!=nil {t.Fatalf("host %q rejected: %v",host,err)}
 }
}

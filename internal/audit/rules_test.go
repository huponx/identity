package audit

import (
	"testing"

	"github.com/huponx/gocommon/auditclient"
	identityv1 "github.com/huponx/protogen/go/identity/v1"
)

func TestRulesAreValid(t *testing.T) {
	if err := auditclient.Validate(Rules, identityv1.File_identity_v1_identity_proto); err != nil {
		t.Fatal(err)
	}
}

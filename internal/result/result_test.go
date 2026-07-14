package result

import (
	"encoding/json"
	"testing"
)

func TestFailureSerializes(t *testing.T) {
	response := Failure("exec-1", "prod", "read", false, "invalid_config", "bad")
	data, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) == "" || response.Error.Code != "invalid_config" {
		t.Fatal("failure response is not serializable")
	}
}

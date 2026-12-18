package auth

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGetAPIKey(t *testing.T) {
	t.Run("returns API key when authorization header is present", func(t *testing.T) {
		headers := http.Header{}
		headers.Set("Authorization", "ApiKey my-api-key")
		apiKey, err := GetAPIKey(headers)
		assert.NoError(t, err)
		assert.Equal(t, "my-api-key", apiKey)
	})
}

func TestGetAPIKeyMalformedHeader(t *testing.T) {
	t.Run("returns error when authorization header is malformed", func(t *testing.T) {
		headers := http.Header{}
		headers.Set("Authorization", "ApiKey")
		apiKey, err := GetAPIKey(headers)
		assert.Equal(t, "", apiKey)
		assert.EqualError(t, err, "malformed authorization header")
	})
}

func TestGetAPIKeyMissingHeader(t *testing.T) {
	t.Run("returns error when authorization header is missing", func(t *testing.T) {
		headers := http.Header{}
		apiKey, err := GetAPIKey(headers)
		assert.Equal(t, "", apiKey)
		assert.Equal(t, ErrNoAuthHeaderIncluded, err)
	})
}

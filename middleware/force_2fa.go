package middleware

import (
	"net/http"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/model"

	"github.com/gin-gonic/gin"
)

func sessionInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		return int(x), true
	case float32:
		return int(x), true
	default:
		return 0, false
	}
}

// isForce2FAExemptRoute lists routes a user without 2FA/passkey may call while policy is enforced.
func isForce2FAExemptRoute(method, path string) bool {
	switch {
	case method == http.MethodGet && path == "/api/user/logout":
		return true
	case method == http.MethodGet && strings.HasPrefix(path, "/api/user/self"):
		return true
	case method == http.MethodGet && path == "/api/user/passkey":
		return true
	case method == http.MethodPost && path == "/api/user/passkey/register/begin":
		return true
	case method == http.MethodPost && path == "/api/user/passkey/register/finish":
		return true
	case method == http.MethodGet && path == "/api/user/2fa/status":
		return true
	case method == http.MethodPost && path == "/api/user/2fa/setup":
		return true
	case method == http.MethodPost && path == "/api/user/2fa/enable":
		return true
	}
	return false
}

// CheckForce2FAWebSession enforces Force2FAForAllUsers for cookie/session dashboard API (see UserAuth).
func CheckForce2FAWebSession(c *gin.Context, userId, role int) bool {
	if !common.Force2FAForAllUsers {
		return true
	}
	_ = role // 含超级管理员在内统一要求第二因子
	if model.UserHasSecondFactor(userId) {
		return true
	}
	if isForce2FAExemptRoute(c.Request.Method, c.Request.URL.Path) {
		return true
	}
	c.JSON(http.StatusOK, gin.H{
		"success": false,
		"code":    "force_2fa_required",
		"message": common.TranslateMessage(c, i18n.MsgUserMustEnable2FA),
	})
	c.Abort()
	return false
}

// CheckForce2FATokenAuth enforces the same policy for relay / API key requests.
func CheckForce2FATokenAuth(c *gin.Context, userId int) bool {
	if !common.Force2FAForAllUsers {
		return true
	}
	if model.UserHasSecondFactor(userId) {
		return true
	}
	abortWithOpenAiMessage(c, http.StatusForbidden, common.TranslateMessage(c, i18n.MsgUserMustEnable2FA))
	return false
}

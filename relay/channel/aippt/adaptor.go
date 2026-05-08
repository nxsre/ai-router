package aippt

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/dto"
	"github.com/QuantumNous/new-api/relay/channel"
	"github.com/QuantumNous/new-api/relay/channel/openai"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	relayconstant "github.com/QuantumNous/new-api/relay/constant"
	"github.com/QuantumNous/new-api/types"
	"github.com/gin-gonic/gin"
	"github.com/samber/lo"
)

// ChannelName 用于 /v1/models 等展示
const ChannelName = "aippt"

// ModelAipptPPT 默认模型名，可在渠道中配置任意名称；请求需匹配该渠道绑定的模型之一。
const ModelAipptPPT = "aippt-ppt"

// Adaptor 将 OpenAI 聊天请求转为 AiPPT 标题生成并返回含下载链接的 assistant 消息。
type Adaptor struct{}

func (a *Adaptor) Init(_ *relaycommon.RelayInfo) {}

func (a *Adaptor) GetRequestURL(info *relaycommon.RelayInfo) (string, error) {
	if info == nil {
		return "", errors.New("aippt: relay info is nil")
	}
	base := strings.TrimSpace(info.ChannelBaseUrl)
	if base == "" {
		if info.ChannelType > 0 && info.ChannelType < len(constant.ChannelBaseURLs) {
			base = constant.ChannelBaseURLs[info.ChannelType]
		}
	}
	if base == "" {
		base = "https://co.aippt.cn"
	}
	return strings.TrimRight(base, "/") + "/aippt", nil
}

func (a *Adaptor) SetupRequestHeader(c *gin.Context, h *http.Header, info *relaycommon.RelayInfo) error {
	channel.SetupApiRequestHeader(info, c, h)
	if h.Get("Content-Type") == "" {
		h.Set("Content-Type", "application/json")
	}
	return nil
}

func (a *Adaptor) ConvertOpenAIRequest(c *gin.Context, info *relaycommon.RelayInfo, request *dto.GeneralOpenAIRequest) (any, error) {
	if request == nil {
		return nil, errors.New("aippt: request is nil")
	}
	if lo.FromPtr(request.Stream) {
		return nil, errors.New("aippt: streaming is not supported; set stream to false")
	}
	return request, nil
}

// generic stubs
func (a *Adaptor) ConvertClaudeRequest(*gin.Context, *relaycommon.RelayInfo, *dto.ClaudeRequest) (any, error) {
	return nil, errors.New("aippt: not supported")
}
func (a *Adaptor) ConvertGeminiRequest(*gin.Context, *relaycommon.RelayInfo, *dto.GeminiChatRequest) (any, error) {
	return nil, errors.New("aippt: not supported")
}
func (a *Adaptor) ConvertRerankRequest(*gin.Context, int, dto.RerankRequest) (any, error) {
	return nil, errors.New("aippt: not supported")
}
func (a *Adaptor) ConvertEmbeddingRequest(*gin.Context, *relaycommon.RelayInfo, dto.EmbeddingRequest) (any, error) {
	return nil, errors.New("aippt: not supported")
}
func (a *Adaptor) ConvertAudioRequest(*gin.Context, *relaycommon.RelayInfo, dto.AudioRequest) (io.Reader, error) {
	return nil, errors.New("aippt: not supported")
}
func (a *Adaptor) ConvertImageRequest(*gin.Context, *relaycommon.RelayInfo, dto.ImageRequest) (any, error) {
	return nil, errors.New("aippt: not supported")
}
func (a *Adaptor) ConvertOpenAIResponsesRequest(*gin.Context, *relaycommon.RelayInfo, dto.OpenAIResponsesRequest) (any, error) {
	return nil, errors.New("aippt: not supported")
}

// DoRequest 本地执行 AiPPT 全流程并伪造 HTTP 200 响应体（OpenAI chat.completion JSON）。
func (a *Adaptor) DoRequest(c *gin.Context, info *relaycommon.RelayInfo, requestBody io.Reader) (any, error) {
	if info == nil {
		return nil, fmt.Errorf("aippt: relay info is nil")
	}
	if info.RelayMode != relayconstant.RelayModeChatCompletions {
		return nil, fmt.Errorf("aippt: only /v1/chat/completions is supported")
	}
	raw, err := io.ReadAll(requestBody)
	if err != nil {
		return nil, err
	}
	var req dto.GeneralOpenAIRequest
	if err = json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("aippt: bad request: %w", err)
	}
	if lo.FromPtr(req.Stream) {
		return nil, fmt.Errorf("aippt: streaming is not supported")
	}
	title, err := lastUserText(&req)
	if err != nil {
		return nil, err
	}
	app, sec, uid, err := ParseChannelKey(info.ApiKey)
	if err != nil {
		return nil, err
	}
	base := strings.TrimSpace(info.ChannelBaseUrl)
	if base == "" {
		if info.ChannelType > 0 && info.ChannelType < len(constant.ChannelBaseURLs) {
			base = constant.ChannelBaseURLs[info.ChannelType]
		}
	}
	client := &Client{
		BaseURL:   base,
		AppKey:    app,
		SecretKey: sec,
		UID:       uid,
	}
	result, err := client.GenerateFromTitle(title)
	if err != nil {
		return nil, err
	}
	msg := buildAssistantMessage(result)
	return a.okResponse(info, &req, msg)
}

// okResponse 成功：返回 OpenAI 格式
func (a *Adaptor) okResponse(info *relaycommon.RelayInfo, req *dto.GeneralOpenAIRequest, content string) (any, error) {
	out := dto.OpenAITextResponse{
		Id:      "chatcmpl-aippt-" + strconv.FormatInt(time.Now().UnixNano(), 10),
		Object:  "chat.completion",
		Created: time.Now().Unix(),
		Model:   info.OriginModelName,
		Choices: []dto.OpenAITextResponseChoice{{
			Index: 0,
			Message: dto.Message{
				Role:    "assistant",
				Content: content,
			},
			FinishReason: "stop",
		}},
		Usage: dto.Usage{
			PromptTokens:     0,
			CompletionTokens: 0,
			TotalTokens:      0,
		},
	}
	if out.Model == "" {
		out.Model = ModelAipptPPT
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(string(b))),
	}, nil
}

func (a *Adaptor) DoResponse(c *gin.Context, resp *http.Response, info *relaycommon.RelayInfo) (any, *types.NewAPIError) {
	if resp == nil {
		return nil, types.NewError(errors.New("aippt: empty response"), types.ErrorCodeBadResponse)
	}
	return openai.OpenaiHandler(c, info, resp)
}

func (a *Adaptor) GetModelList() []string {
	return []string{ModelAipptPPT}
}

func (a *Adaptor) GetChannelName() string {
	return ChannelName
}

func lastUserText(req *dto.GeneralOpenAIRequest) (string, error) {
	if req == nil || len(req.Messages) == 0 {
		return "", fmt.Errorf("aippt: messages are required; put the PPT title/topic in the last user message")
	}
	for i := len(req.Messages) - 1; i >= 0; i-- {
		m := req.Messages[i]
		if m.Role != "user" {
			continue
		}
		if m.IsStringContent() {
			s := strings.TrimSpace(m.StringContent())
			if s != "" {
				return s, nil
			}
		}
	}
	return "", fmt.Errorf("aippt: need a non-empty last user text message (PPT 标题/主题)")
}

func buildAssistantMessage(r *GenerateResult) string {
	var b strings.Builder
	b.WriteString("PPT 已生成（AiPPT）。\n\n")
	b.WriteString("下载（临时有效，请尽快保存）：\n")
	b.WriteString(r.DownloadURL)
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "task_id: %s\n", r.TaskID)
	fmt.Fprintf(&b, "design_id: %s\ntemplate_id: %s\n", r.DesignID, r.TemplateID)
	if strings.TrimSpace(r.OutlineDraft) != "" {
		b.WriteString("\n大纲预览（节选）：\n")
		p := r.OutlineDraft
		if len([]rune(p)) > 500 {
			p = string([]rune(p)[:500]) + "…"
		}
		b.WriteString(p)
	}
	return b.String()
}

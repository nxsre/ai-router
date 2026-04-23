package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	defaultBaseURL = "https://api.openai.com/v1"
	defaultModel   = "gpt-4.1-mini"
)

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error,omitempty"`
}

func main() {
	apiKey := strings.TrimSpace(os.Getenv("OPENAI_API_KEY"))
	if apiKey == "" {
		fmt.Fprintln(os.Stderr, "请先设置 OPENAI_API_KEY")
		os.Exit(1)
	}

	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("OPENAI_BASE_URL")), "/")
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	model := strings.TrimSpace(os.Getenv("OPENAI_MODEL"))
	if model == "" {
		model = defaultModel
	}

	question := "用一句话解释什么是大语言模型。"
	if len(os.Args) > 1 {
		question = strings.Join(os.Args[1:], " ")
	}

	reqBody := chatRequest{
		Model: model,
		Messages: []chatMessage{
			{Role: "system", Content: "你是一个简洁的 AI 助手。"},
			{Role: "user", Content: question},
		},
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		fmt.Fprintln(os.Stderr, "marshal request failed:", err)
		os.Exit(1)
	}

	req, err := http.NewRequest(http.MethodPost, baseURL+"/chat/completions", bytes.NewReader(raw))
	if err != nil {
		fmt.Fprintln(os.Stderr, "build request failed:", err)
		os.Exit(1)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "request failed:", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read response failed:", err)
		os.Exit(1)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fmt.Fprintf(os.Stderr, "http %d: %s\n", resp.StatusCode, string(body))
		os.Exit(1)
	}

	var out chatResponse
	if err := json.Unmarshal(body, &out); err != nil {
		fmt.Fprintln(os.Stderr, "decode response failed:", err)
		os.Exit(1)
	}
	if out.Error != nil {
		fmt.Fprintf(os.Stderr, "api error: %s (%s)\n", out.Error.Message, out.Error.Type)
		os.Exit(1)
	}
	if len(out.Choices) == 0 {
		fmt.Fprintln(os.Stderr, "empty choices")
		os.Exit(1)
	}

	fmt.Println(out.Choices[0].Message.Content)
}


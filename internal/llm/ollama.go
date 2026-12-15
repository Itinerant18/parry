package llm

import (
	"context"
	"errors"
)

type ollama struct{ transport }

func (o ollama) HealthCheck(ctx context.Context) error {
	var tags struct {
		Models []any `json:"models"`
	}
	if err := o.send(ctx, "/api/tags", nil, &tags); err != nil {
		return err
	}
	if tags.Models == nil {
		return errors.New("invalid Ollama model list")
	}
	return nil
}

func (o ollama) complete(ctx context.Context, messages []message, _ string, format schema) (string, error) {
	payload := map[string]any{
		"model": o.Model, "messages": messages, "stream": false, "format": format,
		"options": map[string]any{"temperature": 0},
	}
	var resp struct {
		Message    message `json:"message"`
		Done       bool    `json:"done"`
		DoneReason string  `json:"done_reason"`
		Error      string  `json:"error"`
	}
	if err := o.send(ctx, "/api/chat", payload, &resp); err != nil {
		return "", err
	}
	if resp.Error != "" {
		return "", errors.New("request rejected by Ollama. Check the installed model")
	}
	if !resp.Done || (resp.DoneReason != "" && resp.DoneReason != "stop") {
		return "", errors.New("truncated or incomplete Ollama response")
	}
	return resp.Message.Content, nil
}

package llm

import (
	"context"
	"errors"
	"strings"
)

// anthropicVersion pins the Messages API version header.
const anthropicVersion = "2026-10-21"

// anthropic uses the Messages API with structured outputs: the closed JSON
// Schema goes in output_config.format (GA, no beta header). A refusal or a
// max_tokens stop means the JSON may not match the schema, so both fail.
type anthropic struct{ transport }

func (a anthropic) HealthCheck(ctx context.Context) error {
	var models struct {
		Data []any `json:"data"`
	}
	if err := a.send(ctx, "/models", nil, &models); err != nil {
		return err
	}
	if models.Data == nil {
		return errors.New("invalid anthropic model list")
	}
	return nil
}

func (a anthropic) complete(ctx context.Context, messages []message, _ string, format schema) (string, error) {
	var system string
	var turns []message
	for _, m := range messages {
		if m.Role == "system" {
			system = m.Content
			continue
		}
		turns = append(turns, m)
	}
	payload := map[string]any{
		"model": a.Model, "max_tokens": 2048, "system": system, "messages": turns,
		"output_config": map[string]any{"format": map[string]any{"type": "json_schema", "schema": format}},
	}
	var resp struct {
		Type    string `json:"type"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
	}
	if err := a.send(ctx, "/messages", payload, &resp); err != nil {
		return "", err
	}
	switch resp.StopReason {
	case "end_turn", "stop_sequence":
	case "refusal":
		return "", errors.New("anthropic refused the request")
	case "max_tokens":
		return "", errors.New("anthropic response truncated at token limit")
	default:
		return "", errors.New("incomplete anthropic response")
	}
	var text strings.Builder
	for _, block := range resp.Content {
		if block.Type == "text" {
			text.WriteString(block.Text)
		}
	}
	return text.String(), nil
}

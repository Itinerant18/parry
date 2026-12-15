package llm

import (
	"context"
	"errors"
	"net/url"
	"strings"
)

// gemini calls generateContent with the closed JSON Schema as the response
// schema (generationConfig.responseFormat.text, JSON-Schema mode, which
// accepts ["string","null"] unions and additionalProperties: false). A
// blocked prompt or any finishReason other than STOP fails.
type gemini struct{ transport }

func (g gemini) HealthCheck(ctx context.Context) error {
	var models struct {
		Models []any `json:"models"`
	}
	if err := g.send(ctx, "/models", nil, &models); err != nil {
		return err
	}
	if models.Models == nil {
		return errors.New("invalid gemini model list")
	}
	return nil
}

type geminiPart struct {
	Text string `json:"text"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

func (g gemini) complete(ctx context.Context, messages []message, _ string, format schema) (string, error) {
	var system *geminiContent
	var contents []geminiContent
	for _, m := range messages {
		if m.Role == "system" {
			system = &geminiContent{Parts: []geminiPart{{m.Content}}}
			continue
		}
		contents = append(contents, geminiContent{Role: "user", Parts: []geminiPart{{m.Content}}})
	}
	payload := map[string]any{
		"contents": contents,
		"generationConfig": map[string]any{
			"temperature": 0, "maxOutputTokens": 2048,
			"responseFormat": map[string]any{"text": map[string]any{"mimeType": "APPLICATION_JSON", "schema": format}},
		},
	}
	if system != nil {
		payload["systemInstruction"] = system
	}
	var resp struct {
		Candidates []struct {
			Content      geminiContent `json:"content"`
			FinishReason string        `json:"finishReason"`
		} `json:"candidates"`
		PromptFeedback struct {
			BlockReason string `json:"blockReason"`
		} `json:"promptFeedback"`
	}
	if err := g.send(ctx, "/models/"+url.PathEscape(g.Model)+":generateContent", payload, &resp); err != nil {
		return "", err
	}
	if resp.PromptFeedback.BlockReason != "" {
		return "", errors.New("gemini refused the request")
	}
	if len(resp.Candidates) == 0 {
		return "", errors.New("gemini returned no candidates")
	}
	c := resp.Candidates[0]
	switch c.FinishReason {
	case "STOP":
	case "MAX_TOKENS":
		return "", errors.New("gemini response truncated at token limit")
	case "SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII":
		return "", errors.New("gemini refused the request")
	default:
		return "", errors.New("incomplete gemini response")
	}
	var text strings.Builder
	for _, p := range c.Content.Parts {
		text.WriteString(p.Text)
	}
	return text.String(), nil
}

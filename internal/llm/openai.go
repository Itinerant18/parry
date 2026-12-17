package llm

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
)

type openAI struct{ transport }

func (o openAI) HealthCheck(ctx context.Context) error {
	var models struct {
		Data []any `json:"data"`
	}
	if err := o.send(ctx, "/models", nil, &models); err != nil {
		return err
	}
	if models.Data == nil {
		return errors.New("invalid OpenAI model list")
	}
	return nil
}

func (o openAI) complete(ctx context.Context, messages []message, name string, format schema) (string, error) {
	payload := map[string]any{
		"model": o.Model, "messages": messages, "stream": false,
		"response_format": map[string]any{
			"type":        "json_schema",
			"json_schema": map[string]any{"name": name, "strict": true, "schema": format},
		},
	}
	var resp struct {
		Error   *struct{} `json:"error"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Refusal *string `json:"refusal"`
				Content string  `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	err := o.send(ctx, "/chat/completions", payload, &resp)
	// Constrained decoding first. Some compatible hosts (DeepSeek, DashScope,
	// Moonshot, NVIDIA) reject json_schema with HTTP 400 but support
	// json_object. Retry once in JSON mode with the schema in the system
	// prompt. SECURITY TRADE-OFF: decoding is then unconstrained, so the
	// reply relies on connector.request's local closed-schema check, which
	// already runs for every provider. Never for OpenAI itself or llama-server.
	var status httpStatus
	if errors.As(err, &status) && status.code == 400 && o.Provider == "openai" && o.BaseURL != cloudDefaults["openai"].BaseURL {
		spec, jerr := json.Marshal(format)
		if jerr != nil || len(messages) == 0 || messages[0].Role != "system" {
			return "", err
		}
		fallback := slices.Clone(messages)
		fallback[0].Content += "\nRespond with only one JSON object that matches this JSON Schema exactly:\n" + string(spec)
		payload["messages"] = fallback
		payload["response_format"] = map[string]any{"type": "json_object"}
		err = o.send(ctx, "/chat/completions", payload, &resp)
	}
	if err != nil {
		return "", err
	}
	if resp.Error != nil || len(resp.Choices) == 0 {
		return "", errors.New("OpenAI returned no choices")
	}
	choice := resp.Choices[0]
	if choice.Message.Refusal != nil && *choice.Message.Refusal != "" {
		return "", errors.New("OpenAI refused the request")
	}
	if choice.FinishReason == "length" {
		return "", errors.New("OpenAI response truncated at token limit")
	}
	if choice.FinishReason != "stop" {
		return "", errors.New("incomplete OpenAI response")
	}
	return choice.Message.Content, nil
}

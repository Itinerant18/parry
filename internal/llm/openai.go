package llm

import (
	"context"
	"errors"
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
	if err := o.send(ctx, "/chat/completions", payload, &resp); err != nil {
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

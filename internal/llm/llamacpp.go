package llm

// llamaCPP talks to a local llama-server through its OpenAI-compatible
// /v1/chat/completions endpoint. llama-server compiles the json_schema
// response_format into a GBNF grammar, so decoding is constrained at the
// sampler; finish_reason "length" still signals truncation. It reuses the
// OpenAI wire format, including refusal and finish_reason checks.
type llamaCPP struct{ openAI }

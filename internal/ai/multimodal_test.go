package ai

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var (
	// Minimal valid 1x1 PNG bytes for deterministic multimodal tests.
	samplePNGBytes  = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R'}
	sampleJPEGBytes = []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01}
	sampleWebPBytes = []byte{'R', 'I', 'F', 'F', 0x14, 0x00, 0x00, 0x00, 'W', 'E', 'B', 'P', 'V', 'P', '8', ' '}
	sampleGIFBytes  = []byte{'G', 'I', 'F', '8', '9', 'a', 0x01, 0x00, 0x01, 0x00}
)

func TestSanitizeImageAttachmentsValidationAndStripping(t *testing.T) {
	pngB64 := base64.StdEncoding.EncodeToString(samplePNGBytes)
	jpegB64 := base64.StdEncoding.EncodeToString(sampleJPEGBytes)
	webpB64 := base64.StdEncoding.EncodeToString(sampleWebPBytes)
	gifB64 := base64.StdEncoding.EncodeToString(sampleGIFBytes)

	t.Run("valid_mimes_and_data_uri_stripping", func(t *testing.T) {
		in := []ImageAttachment{
			{
				ID:         "shot-1",
				Name:       "flash_news.png",
				MimeType:   "IMAGE/PNG",
				DataBase64: "data:image/png;base64," + pngB64,
				Width:      1280,
				Height:     720,
				Note:       "7x24 flash news feed",
			},
			{
				// Empty MimeType inferred cleanly from data URI.
				Name:       "login.jpg",
				DataBase64: "data:image/jpeg;base64, " + jpegB64 + "\n",
			},
			{
				Name:       "card.webp",
				MimeType:   "image/webp",
				DataBase64: strings.TrimRight(webpB64, "="), // raw unpadded base64
			},
			{
				MimeType:   "image/gif",
				DataBase64: gifB64,
			},
		}

		got, err := SanitizeImageAttachments(in)
		if err != nil {
			t.Fatalf("SanitizeImageAttachments valid inputs failed: %v", err)
		}
		if len(got) != 4 {
			t.Fatalf("len(got) = %d, want 4", len(got))
		}
		if got[0].MimeType != "image/png" || got[0].DataBase64 != pngB64 || got[0].SizeBytes != int64(len(samplePNGBytes)) {
			t.Fatalf("unexpected sanitized PNG: %+v", got[0])
		}
		if got[1].MimeType != "image/jpeg" || got[1].DataBase64 != jpegB64 || got[1].ID != "img-2" {
			t.Fatalf("unexpected sanitized JPEG: %+v", got[1])
		}
		if got[2].MimeType != "image/webp" || got[2].DataBase64 != webpB64 {
			t.Fatalf("unexpected sanitized WebP: %+v", got[2])
		}
		if got[3].MimeType != "image/gif" || got[3].Name != "screenshot-4.gif" {
			t.Fatalf("unexpected sanitized GIF: %+v", got[3])
		}

		// StripImageBase64 clears base64 without mutating original slice.
		stripped := StripImageBase64(got)
		if len(stripped) != 4 {
			t.Fatalf("len(stripped) = %d, want 4", len(stripped))
		}
		for i := range stripped {
			if stripped[i].DataBase64 != "" {
				t.Errorf("stripped[%d].DataBase64 not cleared", i)
			}
			if got[i].DataBase64 == "" {
				t.Errorf("StripImageBase64 mutated original slice at index %d", i)
			}
			if stripped[i].Name != got[i].Name || stripped[i].MimeType != got[i].MimeType || stripped[i].SizeBytes != got[i].SizeBytes || stripped[i].Note != got[i].Note {
				t.Errorf("stripped[%d] lost metadata: got %+v vs orig %+v", i, stripped[i], got[i])
			}
		}
	})

	t.Run("reject_disallowed_mimes_and_mismatches", func(t *testing.T) {
		badCases := []struct {
			name string
			img  ImageAttachment
		}{
			{"svg", ImageAttachment{MimeType: "image/svg+xml", DataBase64: pngB64}},
			{"text", ImageAttachment{MimeType: "text/plain", DataBase64: pngB64}},
			{"pdf", ImageAttachment{MimeType: "application/pdf", DataBase64: pngB64}},
			{"bmp", ImageAttachment{MimeType: "image/bmp", DataBase64: pngB64}},
			{"empty_mime", ImageAttachment{DataBase64: pngB64}},
			{"data_uri_bad_mime", ImageAttachment{DataBase64: "data:image/svg+xml;base64," + pngB64}},
			{"data_uri_mismatch", ImageAttachment{MimeType: "image/png", DataBase64: "data:image/jpeg;base64," + jpegB64}},
			{"data_uri_not_base64", ImageAttachment{MimeType: "image/png", DataBase64: "data:image/png,rawdata"}},
			{"empty_b64", ImageAttachment{MimeType: "image/png", DataBase64: "   "}},
			{"invalid_b64", ImageAttachment{MimeType: "image/png", DataBase64: "!!!not-base64!!!"}},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := SanitizeImageAttachments([]ImageAttachment{tc.img}); err == nil {
					t.Errorf("expected error for %s, got nil", tc.name)
				}
			})
		}
	})

	t.Run("reject_too_many_images", func(t *testing.T) {
		six := make([]ImageAttachment, MaxImageAttachments)
		for i := range six {
			six[i] = ImageAttachment{MimeType: "image/png", DataBase64: pngB64}
		}
		if got, err := SanitizeImageAttachments(six); err != nil || len(got) != MaxImageAttachments {
			t.Fatalf("expected 6 images to pass, got len=%d err=%v", len(got), err)
		}

		seven := append(six, ImageAttachment{MimeType: "image/png", DataBase64: pngB64})
		if _, err := SanitizeImageAttachments(seven); err == nil {
			t.Fatal("expected error for 7 images (>6 max), got nil")
		}
	})

	t.Run("reject_oversized_single_and_total", func(t *testing.T) {
		exactMax := bytes.Repeat([]byte{0x42}, MaxImageAttachmentBytes)
		exactB64 := base64.StdEncoding.EncodeToString(exactMax)
		if got, err := SanitizeImageAttachments([]ImageAttachment{
			{MimeType: "image/png", DataBase64: exactB64},
		}); err != nil || len(got) != 1 || got[0].SizeBytes != MaxImageAttachmentBytes {
			t.Fatalf("exact 4 MiB image should pass, got len=%d err=%v", len(got), err)
		}

		overOne := bytes.Repeat([]byte{0x42}, MaxImageAttachmentBytes+1)
		overOneB64 := base64.StdEncoding.EncodeToString(overOne)
		if _, err := SanitizeImageAttachments([]ImageAttachment{
			{MimeType: "image/png", DataBase64: overOneB64},
		}); err == nil {
			t.Fatal("expected >4 MiB single image to fail, got nil")
		}

		// 4 images * 3.5 MiB = 14 MiB > 12 MiB total cap.
		chunk := bytes.Repeat([]byte{0x55}, 3*1024*1024+512*1024)
		chunkB64 := base64.StdEncoding.EncodeToString(chunk)
		four := []ImageAttachment{
			{MimeType: "image/png", DataBase64: chunkB64},
			{MimeType: "image/png", DataBase64: chunkB64},
			{MimeType: "image/png", DataBase64: chunkB64},
			{MimeType: "image/png", DataBase64: chunkB64},
		}
		if _, err := SanitizeImageAttachments(four); err == nil {
			t.Fatal("expected 14 MiB total images (>12 MiB cap) to fail, got nil")
		}
	})
}

func TestMultimodalProviderWireSerialization(t *testing.T) {
	pngB64 := base64.StdEncoding.EncodeToString(samplePNGBytes)
	jpegB64 := base64.StdEncoding.EncodeToString(sampleJPEGBytes)
	webpB64 := base64.StdEncoding.EncodeToString(sampleWebPBytes)

	t.Run("openai_compat_plain_and_multimodal", func(t *testing.T) {
		var mu sync.Mutex
		var bodies []map[string]any
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			bodies = append(bodies, body)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok-openai"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		}))

		client := NewClient()
		attach(client)
		prof := ProviderConfig{
			Provider: ProviderOpenAICompat,
			BaseURL:  baseURL,
			APIKey:   "sk-test-openai",
			Model:    "gpt-4o",
		}

		// 1. Plain text preserves string content (100% backward compatible).
		if _, err := client.Complete(context.Background(), prof, "sys", "plain prompt"); err != nil {
			t.Fatalf("plain Complete failed: %v", err)
		}

		// 2. Multimodal images serialize as content parts array with data: URI.
		if _, err := client.CompleteWithImages(context.Background(), prof, "sys", "inspect screen", []ImageAttachment{
			{MimeType: "image/png", DataBase64: "data:image/png;base64," + pngB64},
		}); err != nil {
			t.Fatalf("CompleteWithImages failed: %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(bodies) != 2 {
			t.Fatalf("captured %d bodies, want 2", len(bodies))
		}

		plainMsgs := bodies[0]["messages"].([]any)
		plainUser := plainMsgs[1].(map[string]any)
		if contentStr, ok := plainUser["content"].(string); !ok || contentStr != "plain prompt" {
			t.Fatalf("plain OpenAI user content = %T(%v), want string \"plain prompt\"", plainUser["content"], plainUser["content"])
		}

		mmMsgs := bodies[1]["messages"].([]any)
		mmUser := mmMsgs[1].(map[string]any)
		parts, ok := mmUser["content"].([]any)
		if !ok || len(parts) != 2 {
			t.Fatalf("multimodal OpenAI user content = %#v, want 2-element array", mmUser["content"])
		}
		textPart := parts[0].(map[string]any)
		if textPart["type"] != "text" || textPart["text"] != "inspect screen" {
			t.Fatalf("unexpected OpenAI text part: %#v", textPart)
		}
		imgPart := parts[1].(map[string]any)
		imgURL := imgPart["image_url"].(map[string]any)["url"]
		wantURL := "data:image/png;base64," + pngB64
		if imgPart["type"] != "image_url" || imgURL != wantURL {
			t.Fatalf("unexpected OpenAI image_url part: %#v (want %q)", imgPart, wantURL)
		}
	})

	t.Run("anthropic_plain_and_multimodal", func(t *testing.T) {
		var mu sync.Mutex
		var bodies []map[string]any
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			bodies = append(bodies, body)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"ok-anthropic"}],"usage":{"input_tokens":12,"output_tokens":6}}`))
		}))

		client := NewClient()
		attach(client)
		prof := ProviderConfig{
			Provider: ProviderAnthropic,
			BaseURL:  baseURL,
			APIKey:   "sk-ant-test",
			Model:    "claude-sonnet-4-20250514",
		}

		if _, err := client.Complete(context.Background(), prof, "sys-anth", "plain anth"); err != nil {
			t.Fatalf("plain Anthropic Complete failed: %v", err)
		}
		if _, err := client.CompleteWithImages(context.Background(), prof, "sys-anth", "inspect anth", []ImageAttachment{
			{MimeType: "image/jpeg", DataBase64: jpegB64},
		}); err != nil {
			t.Fatalf("multimodal Anthropic CompleteWithImages failed: %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(bodies) != 2 {
			t.Fatalf("captured %d bodies, want 2", len(bodies))
		}

		plainMsg := bodies[0]["messages"].([]any)[0].(map[string]any)
		if contentStr, ok := plainMsg["content"].(string); !ok || contentStr != "plain anth" {
			t.Fatalf("plain Anthropic content = %T(%v), want string", plainMsg["content"], plainMsg["content"])
		}

		if bodies[1]["system"] != "sys-anth" {
			t.Fatalf("Anthropic system = %v, want sys-anth", bodies[1]["system"])
		}
		mmMsg := bodies[1]["messages"].([]any)[0].(map[string]any)
		blocks, ok := mmMsg["content"].([]any)
		if !ok || len(blocks) != 2 {
			t.Fatalf("multimodal Anthropic content = %#v, want 2 blocks", mmMsg["content"])
		}
		if blocks[0].(map[string]any)["type"] != "text" || blocks[0].(map[string]any)["text"] != "inspect anth" {
			t.Fatalf("unexpected Anthropic text block: %#v", blocks[0])
		}
		imgBlock := blocks[1].(map[string]any)
		src := imgBlock["source"].(map[string]any)
		if imgBlock["type"] != "image" || src["type"] != "base64" || src["media_type"] != "image/jpeg" || src["data"] != jpegB64 {
			t.Fatalf("unexpected Anthropic image block: %#v", imgBlock)
		}
	})

	t.Run("gemini_plain_and_multimodal", func(t *testing.T) {
		var mu sync.Mutex
		var bodies []map[string]any
		baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			bodies = append(bodies, body)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"ok-gemini"}]}}],"usageMetadata":{"promptTokenCount":14,"candidatesTokenCount":7}}`))
		}))

		client := NewClient()
		attach(client)
		prof := ProviderConfig{
			Provider: ProviderGemini,
			BaseURL:  baseURL,
			APIKey:   "AIza-test",
			Model:    "gemini-2.5-pro",
		}

		if _, err := client.Complete(context.Background(), prof, "sys-gem", "plain gem"); err != nil {
			t.Fatalf("plain Gemini Complete failed: %v", err)
		}
		if _, err := client.CompleteWithImages(context.Background(), prof, "sys-gem", "inspect gem", []ImageAttachment{
			{MimeType: "image/webp", DataBase64: webpB64},
		}); err != nil {
			t.Fatalf("multimodal Gemini CompleteWithImages failed: %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(bodies) != 2 {
			t.Fatalf("captured %d bodies, want 2", len(bodies))
		}

		plainParts := bodies[0]["contents"].([]any)[0].(map[string]any)["parts"].([]any)
		if len(plainParts) != 1 || plainParts[0].(map[string]any)["text"] != "plain gem" {
			t.Fatalf("plain Gemini parts = %#v, want 1 text part", plainParts)
		}

		mmParts := bodies[1]["contents"].([]any)[0].(map[string]any)["parts"].([]any)
		if len(mmParts) != 2 {
			t.Fatalf("multimodal Gemini parts = %#v, want 2 parts", mmParts)
		}
		if mmParts[0].(map[string]any)["text"] != "inspect gem" {
			t.Fatalf("unexpected Gemini text part: %#v", mmParts[0])
		}
		inlineData := mmParts[1].(map[string]any)["inlineData"].(map[string]any)
		if inlineData["mimeType"] != "image/webp" || inlineData["data"] != webpB64 {
			t.Fatalf("unexpected Gemini inlineData part: %#v", inlineData)
		}
	})
}

func TestSwarmOneShotContextImagesKickoffAndPersistenceRedaction(t *testing.T) {
	pngB64 := base64.StdEncoding.EncodeToString(samplePNGBytes)
	jpegB64 := base64.StdEncoding.EncodeToString(sampleJPEGBytes)

	type capturedCall struct {
		IsArrayContent bool
		UserText       string
		ImageURLs      []string
		SystemText     string
	}
	var mu sync.Mutex
	var calls []capturedCall
	staticTurns := 0

	baseURL, attach := startLocalHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var sysText, usrText string
		var imgURLs []string
		isArray := false
		for _, m := range body.Messages {
			if m.Role == "system" {
				_ = json.Unmarshal(m.Content, &sysText)
				continue
			}
			if m.Role == "user" {
				if err := json.Unmarshal(m.Content, &usrText); err != nil {
					var parts []struct {
						Type     string `json:"type"`
						Text     string `json:"text"`
						ImageURL *struct {
							URL string `json:"url"`
						} `json:"image_url"`
					}
					if uerr := json.Unmarshal(m.Content, &parts); uerr == nil {
						isArray = true
						for _, p := range parts {
							if p.Type == "text" {
								usrText += p.Text
							} else if p.Type == "image_url" && p.ImageURL != nil {
								imgURLs = append(imgURLs, p.ImageURL.URL)
							}
						}
					}
				}
			}
		}

		mu.Lock()
		calls = append(calls, capturedCall{
			IsArrayContent: isArray,
			UserText:       usrText,
			ImageURLs:      imgURLs,
			SystemText:     sysText,
		})
		isSynth := strings.Contains(sysText, "Lead Synthesizer")
		turn := 0
		if !isSynth {
			staticTurns++
			turn = staticTurns
		}
		mu.Unlock()

		var content string
		switch {
		case isSynth:
			content = `{"executive_summary":"Visual target screens correlated with static binary.","phase_progress":{"static":"done"},"verified_endpoints":["GET /api/v1/flash/news"],"recovered_algo":"HMAC-SHA256","deployment_ready":false,"overall_verdict":"confirmed"}`
		case turn == 1:
			content = `{"action":"tool","thought":"Inspecting attached UI screenshot first.","plan":"run stub tool","tool":"inspect_ui","args":{"module":"flash_news"}}`
		default:
			content = `{"action":"finish","thought":"Static analysis complete.","plan":"finalize","conclusion":"Matched flash news endpoint from visual reference.","key_findings":["GET /api/v1/flash/news"],"verdict":"confirmed","confidence":0.92}`
		}

		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"content": content}},
			},
			"usage": map[string]int{"prompt_tokens": 30, "completion_tokens": 15},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))

	capDir := t.TempDir()
	store, err := NewConfigStore(capDir)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}
	if _, err := store.UpsertProfile(ProviderConfig{
		ID:       "p-mm",
		Name:     "MultimodalMock",
		Provider: ProviderOpenAICompat,
		BaseURL:  baseURL,
		APIKey:   "sk-mm-test",
		Model:    "gpt-4o",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if err := store.SetActiveProfile("p-mm"); err != nil {
		t.Fatalf("SetActiveProfile: %v", err)
	}

	client := NewClient()
	attach(client)
	runner := NewSwarmRunner(capDir, store, client)
	runner.retryBaseDelay = 1

	toolProvider := func(role string) ([]AgentToolSpec, AgentToolHandler) {
		return []AgentToolSpec{
			{Name: "inspect_ui", Description: "Inspect UI module"},
		}, func(ctx context.Context, call AgentToolCall) (string, error) {
			return `{"endpoint":"/api/v1/flash/news","header":"X-Sign"}`, nil
		}
	}

	// Reject invalid context images before making any LLM request.
	if _, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:        "case-mm-bad",
		Goal:          "Reverse flash news API",
		ExecutionMode: SwarmExecOneShot,
		Roles:         []string{SwarmRoleStatic},
		ContextImages: []ImageAttachment{
			{MimeType: "image/svg+xml", DataBase64: pngB64},
		},
	}, toolProvider, nil); err == nil {
		t.Fatal("expected RunSwarm to reject invalid image MIME type")
	}

	reporterOff := false
	sess, err := runner.RunSwarm(context.Background(), SwarmRunRequest{
		CaseID:          "case-mm-ok",
		Goal:            "Reverse 7x24 flash news endpoint",
		ExecutionMode:   SwarmExecOneShot,
		Roles:           []string{SwarmRoleStatic},
		ReporterEnabled: &reporterOff,
		IntelPolicy:     &SwarmIntelPolicy{Enabled: false},
		ContextImages: []ImageAttachment{
			{
				ID:         "ui-1",
				Name:       "flash_feed.png",
				MimeType:   "image/png",
				DataBase64: "data:image/png;base64," + pngB64,
				Note:       "7x24 flash news API screen",
			},
			{
				ID:         "ui-2",
				Name:       "headers.jpg",
				MimeType:   "image/jpeg",
				DataBase64: jpegB64,
				Note:       "request headers capture",
			},
		},
	}, toolProvider, nil)
	if err != nil {
		t.Fatalf("RunSwarm with ContextImages failed: %v", err)
	}

	// Verify 3 LLM calls:
	// 1. Static Analyst kickoff turn -> multimodal array with 2 image_url parts + prompt summary!
	// 2. Static Analyst step 2 (after tool) -> plain string content (no repeated base64 upload)!
	// 3. Lead Synthesizer -> multimodal array with 2 image_url parts + prompt summary!
	mu.Lock()
	captured := append([]capturedCall(nil), calls...)
	mu.Unlock()
	if len(captured) != 3 {
		t.Fatalf("captured %d LLM calls, want 3 (kickoff + step2 + synth)", len(captured))
	}

	wantPNGURL := "data:image/png;base64," + pngB64
	wantJPEGURL := "data:image/jpeg;base64," + jpegB64

	// Kickoff call (index 0)
	if !captured[0].IsArrayContent || len(captured[0].ImageURLs) != 2 {
		t.Fatalf("kickoff call should attach 2 multimodal images, got array=%v urls=%v", captured[0].IsArrayContent, captured[0].ImageURLs)
	}
	if captured[0].ImageURLs[0] != wantPNGURL || captured[0].ImageURLs[1] != wantJPEGURL {
		t.Fatalf("unexpected kickoff image URLs: %v", captured[0].ImageURLs)
	}
	if !strings.Contains(captured[0].UserText, "Attached 2 visual reference screenshot(s):") ||
		!strings.Contains(captured[0].UserText, "flash_feed.png (7x24 flash news API screen)") ||
		!strings.Contains(captured[0].UserText, "Inspect them carefully for target screens, visible API modules, fields, headers, and UI flows.") {
		t.Fatalf("kickoff prompt missing visual summary:\n%s", captured[0].UserText)
	}

	// Second ReAct step (index 1) must stay plain text so base64 isn't re-uploaded every tool step.
	if captured[1].IsArrayContent || len(captured[1].ImageURLs) != 0 {
		t.Fatalf("step 2 should not re-upload raw images, got array=%v urls=%d", captured[1].IsArrayContent, len(captured[1].ImageURLs))
	}

	// Lead Synthesizer call (index 2)
	if !captured[2].IsArrayContent || len(captured[2].ImageURLs) != 2 {
		t.Fatalf("synthesis call should receive 2 multimodal images, got array=%v urls=%v", captured[2].IsArrayContent, captured[2].ImageURLs)
	}
	if !strings.Contains(captured[2].UserText, "Attached 2 visual reference screenshot(s):") {
		t.Fatalf("synthesis prompt missing visual summary:\n%s", captured[2].UserText)
	}

	// Returned session & persisted JSON on disk MUST strip raw DataBase64 while keeping metadata.
	if len(sess.ContextImages) != 2 {
		t.Fatalf("sess.ContextImages len = %d, want 2", len(sess.ContextImages))
	}
	for i, img := range sess.ContextImages {
		if img.DataBase64 != "" {
			t.Errorf("returned sess.ContextImages[%d].DataBase64 was not stripped!", i)
		}
		if img.Name == "" || img.MimeType == "" || img.SizeBytes <= 0 {
			t.Errorf("returned sess.ContextImages[%d] missing metadata: %+v", i, img)
		}
	}

	diskPath := filepath.Join(runner.SwarmDir(), "case-mm-ok.json")
	rawDisk, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatalf("read persisted swarm session JSON: %v", err)
	}
	diskStr := string(rawDisk)
	if strings.Contains(diskStr, pngB64) || strings.Contains(diskStr, jpegB64) || strings.Contains(diskStr, "data_base64") {
		t.Fatalf("persisted session JSON leaked raw base64 data!\n%s", diskStr)
	}
	if !strings.Contains(diskStr, "flash_feed.png") || !strings.Contains(diskStr, "7x24 flash news API screen") {
		t.Fatalf("persisted session JSON missing image metadata:\n%s", diskStr)
	}
}

public class WebhookConfig {
    @Value("${payments.webhook.secret:}")
    private String webhookSecret;
}

namespace Qertum.Services;

/// <summary>
/// A display title for every event in <see cref="WellKnownWebhookEvents"/>: the subject of an email and the heading of
/// a chat message. A new event cannot ship without one (<c>WebhookEventCatalogTests.EveryEventHasATitle</c>).
/// </summary>
public static class WebhookEventTitles
{
    /// <summary>Every event's title, keyed by event name.</summary>
    public static readonly IReadOnlyDictionary<string, string> All = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        [WellKnownWebhookEvents.Created] = "Certificate request created",
        [WellKnownWebhookEvents.Approved] = "Certificate request approved",
        [WellKnownWebhookEvents.Rejected] = "Certificate request rejected",
        [WellKnownWebhookEvents.Issued] = "Certificate issued",
        [WellKnownWebhookEvents.Revoked] = "Certificate revoked",
        [WellKnownWebhookEvents.Renewed] = "Certificate renewed",
        [WellKnownWebhookEvents.Updated] = "Certificate request updated",
        [WellKnownWebhookEvents.Deleted] = "Certificate request deleted",
        [WellKnownWebhookEvents.SettingsUpdated] = "CA settings updated",
        [WellKnownWebhookEvents.RolePermissionsUpdated] = "Role permissions updated",
        [WellKnownWebhookEvents.RolePermissionsRenamed] = "Role renamed",
        [WellKnownWebhookEvents.PqcStageChanged] = "PQC stage changed",
        [WellKnownWebhookEvents.CaApprovalRuleChanged] = "CA approval rule changed",
        [WellKnownWebhookEvents.PqcExceptionCreated] = "PQC exception created",
        [WellKnownWebhookEvents.PqcExceptionRevoked] = "PQC exception revoked",
        [WellKnownWebhookEvents.TemplateCreated] = "Template created",
        [WellKnownWebhookEvents.TemplateUpdated] = "Template updated",
        [WellKnownWebhookEvents.TemplateDeleted] = "Template deleted",
        [WellKnownWebhookEvents.TemplatePolicyChanged] = "Template policy changed",
        [WellKnownWebhookEvents.TemplateIssuerChanged] = "Template issuer changed",
        [WellKnownWebhookEvents.TemplatePqcStageChanged] = "Template PQC stage changed",
        [WellKnownWebhookEvents.ApprovalRequested] = "Approval requested",
        [WellKnownWebhookEvents.ApprovalApproved] = "Approval granted",
        [WellKnownWebhookEvents.ApprovalDenied] = "Approval denied",
        [WellKnownWebhookEvents.ApprovalUsed] = "Approval used",
        [WellKnownWebhookEvents.ApprovalExpired] = "Approval expired",
        [WellKnownWebhookEvents.IssuerStrengthChanged] = "Issuer strength rule changed",
        [WellKnownWebhookEvents.RevokedIssuerModeChanged] = "Revoked issuer mode changed",
        [WellKnownWebhookEvents.TwoPersonApprovalChanged] = "Two-person approval changed",
        [WellKnownWebhookEvents.UpdateCheckChanged] = "Update check changed",
        [WellKnownWebhookEvents.EstPeerRecordingChanged] = "EST peer recording changed",
        [WellKnownWebhookEvents.ProbeSettingsChanged] = "Endpoint probe settings changed",
        [WellKnownWebhookEvents.BulkOperationCompleted] = "Bulk operation completed",
        [WellKnownWebhookEvents.IssuerRegistered] = "Issuer registered",
        [WellKnownWebhookEvents.IssuerCreated] = "Issuer created",
        [WellKnownWebhookEvents.IssuerCertificateInstalled] = "Issuer certificate installed",
        [WellKnownWebhookEvents.IssuerCrlUploaded] = "Issuer CRL uploaded",
        [WellKnownWebhookEvents.IssuerMadeDefault] = "Issuer made default",
        [WellKnownWebhookEvents.IssuerRetired] = "Issuer retired",
        [WellKnownWebhookEvents.IssuerArchived] = "Issuer archived",
        [WellKnownWebhookEvents.IssuerDeleted] = "Issuer deleted",
        [WellKnownWebhookEvents.IssuerDestroyed] = "Issuer destroyed",
        [WellKnownWebhookEvents.IssuancePolicyCreated] = "Issuance policy created",
        [WellKnownWebhookEvents.IssuancePolicyUpdated] = "Issuance policy updated",
        [WellKnownWebhookEvents.IssuancePolicyDeleted] = "Issuance policy deleted",
        [WellKnownWebhookEvents.IssuancePolicyDraftSaved] = "Issuance policy draft saved",
        [WellKnownWebhookEvents.IssuancePolicyDraftDiscarded] = "Issuance policy draft discarded",
        [WellKnownWebhookEvents.IssuancePolicyPublished] = "Issuance policy published",
        [WellKnownWebhookEvents.PrivateKeyDownloaded] = "Private key downloaded",
        [WellKnownWebhookEvents.PfxExported] = "PFX exported",
        [WellKnownWebhookEvents.IssuerKeyDownloaded] = "Issuer private key downloaded",
        [WellKnownWebhookEvents.IssuerPfxExported] = "Issuer PFX exported",
        [WellKnownWebhookEvents.CertificateExpiring] = "Certificate expiring",
        [WellKnownWebhookEvents.RenewalStalled] = "Renewal stalled",
        [WellKnownWebhookEvents.RenewalFailed] = "Renewal failed",
        [WellKnownWebhookEvents.RenewalNotDeployed] = "Renewal not deployed",
        [WellKnownWebhookEvents.InvalidCertificateServed] = "Revoked or expired certificate still served",
        [WellKnownWebhookEvents.AuditCheckpoint] = "Audit checkpoint"
    };

    /// <summary>The event's title; the event name itself for a name the catalogue does not know.</summary>
    public static string TitleOf(string eventName) => All.TryGetValue(eventName, out var title) ? title : eventName;
}

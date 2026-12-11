using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Qertum.Services.Migrations;

/// <inheritdoc />
public partial class _20261209125936_AddDeploymentAcknowledgement : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex(
            name: "IX_DeploymentObservations_CertificateRequestId_Source_Address",
            table: "DeploymentObservations");

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentObservations_Acknowledgement",
            table: "DeploymentObservations",
            columns: new[] { "CertificateRequestId", "Address", "Identifier" },
            unique: true,
            filter: "\"Source\" = 'Acknowledgement'");

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentObservations_CertificateRequestId_Source_Address",
            table: "DeploymentObservations",
            columns: new[] { "CertificateRequestId", "Source", "Address" },
            unique: true,
            filter: "\"Address\" IS NOT NULL AND \"Source\" NOT IN ('AcmeValidation', 'Probe', 'Acknowledgement')");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex(
            name: "IX_DeploymentObservations_Acknowledgement",
            table: "DeploymentObservations");

        migrationBuilder.DropIndex(
            name: "IX_DeploymentObservations_CertificateRequestId_Source_Address",
            table: "DeploymentObservations");

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentObservations_CertificateRequestId_Source_Address",
            table: "DeploymentObservations",
            columns: new[] { "CertificateRequestId", "Source", "Address" },
            unique: true,
            filter: "\"Address\" IS NOT NULL AND \"Source\" NOT IN ('AcmeValidation', 'Probe')");
    }
}

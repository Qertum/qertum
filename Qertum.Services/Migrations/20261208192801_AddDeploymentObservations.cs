using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Qertum.Services.Migrations;

/// <inheritdoc />
public partial class _20261208192801_AddDeploymentObservations : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "RecordEstPeerAddresses",
            table: "Settings",
            type: "INTEGER",
            nullable: false,
            defaultValue: true); // on by default, for existing installations too

        migrationBuilder.AddColumn<string>(
            name: "ValidatedAddress",
            table: "AcmeChallenges",
            type: "TEXT",
            maxLength: 45,
            nullable: true);

        migrationBuilder.CreateTable(
            name: "DeploymentObservations",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                CertificateRequestId = table.Column<Guid>(type: "TEXT", nullable: false),
                Source = table.Column<string>(type: "TEXT", maxLength: 20, nullable: false),
                Address = table.Column<string>(type: "TEXT", maxLength: 45, nullable: true),
                Identifier = table.Column<string>(type: "TEXT", maxLength: 253, nullable: true),
                FirstSeenUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                LastSeenUtc = table.Column<DateTime>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_DeploymentObservations", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentObservations_AcmeValidation",
            table: "DeploymentObservations",
            columns: new[] { "CertificateRequestId", "Address", "Identifier" },
            unique: true,
            filter: "\"Source\" = 'AcmeValidation'");

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentObservations_CertificateRequestId_Source_Address",
            table: "DeploymentObservations",
            columns: new[] { "CertificateRequestId", "Source", "Address" },
            unique: true,
            filter: "\"Address\" IS NOT NULL AND \"Source\" <> 'AcmeValidation'");

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentObservations_LastSeenUtc",
            table: "DeploymentObservations",
            column: "LastSeenUtc");

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentObservations_Retrieved",
            table: "DeploymentObservations",
            column: "CertificateRequestId",
            unique: true,
            filter: "\"Source\" = 'Retrieved'");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "DeploymentObservations");

        migrationBuilder.DropColumn(
            name: "RecordEstPeerAddresses",
            table: "Settings");

        migrationBuilder.DropColumn(
            name: "ValidatedAddress",
            table: "AcmeChallenges");
    }
}

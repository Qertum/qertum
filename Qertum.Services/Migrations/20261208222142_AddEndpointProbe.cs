using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Qertum.Services.Migrations;

/// <inheritdoc />
public partial class _20261208222142_AddEndpointProbe : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex(
            name: "IX_DeploymentObservations_AcmeValidation",
            table: "DeploymentObservations");

        migrationBuilder.DropIndex(
            name: "IX_DeploymentObservations_CertificateRequestId_Source_Address",
            table: "DeploymentObservations");

        migrationBuilder.AddColumn<string>(
            name: "ProbeAllowedNamesJson",
            table: "Settings",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "ProbeAllowedNetworksJson",
            table: "Settings",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<bool>(
            name: "ProbeEnabled",
            table: "Settings",
            type: "INTEGER",
            nullable: false,
            defaultValue: false);

        migrationBuilder.AddColumn<string>(
            name: "ProbePortsJson",
            table: "Settings",
            type: "TEXT",
            nullable: true,
            // Hand-edited: an existing installation gets the default port, like a new one.
            defaultValue: "[443]");

        migrationBuilder.AddColumn<string>(
            name: "LeafSha256",
            table: "CertificateRequests",
            type: "TEXT",
            maxLength: 64,
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "PqcLeafSha256",
            table: "CertificateRequests",
            type: "TEXT",
            maxLength: 64,
            nullable: true);

        migrationBuilder.AddColumn<bool>(
            name: "ProbeExcluded",
            table: "CertificateRequests",
            type: "INTEGER",
            nullable: false,
            defaultValue: false);

        migrationBuilder.CreateTable(
            name: "CertificateNames",
            columns: table => new
            {
                CertificateRequestId = table.Column<Guid>(type: "TEXT", nullable: false),
                Name = table.Column<string>(type: "TEXT", maxLength: 253, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_CertificateNames", x => new { x.CertificateRequestId, x.Name });
            });

        migrationBuilder.CreateTable(
            name: "ProbeStateChanges",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                ProbeTargetId = table.Column<Guid>(type: "TEXT", nullable: false),
                FromState = table.Column<string>(type: "TEXT", maxLength: 20, nullable: true),
                ToState = table.Column<string>(type: "TEXT", maxLength: 20, nullable: false),
                ServedFingerprint = table.Column<string>(type: "TEXT", maxLength: 64, nullable: true),
                AtUtc = table.Column<DateTime>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_ProbeStateChanges", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "ProbeTargets",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                CertificateRequestId = table.Column<Guid>(type: "TEXT", nullable: false),
                Name = table.Column<string>(type: "TEXT", maxLength: 253, nullable: false),
                Address = table.Column<string>(type: "TEXT", maxLength: 45, nullable: true),
                Port = table.Column<int>(type: "INTEGER", nullable: false),
                State = table.Column<string>(type: "TEXT", maxLength: 20, nullable: false),
                UnreachableReason = table.Column<string>(type: "TEXT", maxLength: 20, nullable: true),
                ServedFingerprint = table.Column<string>(type: "TEXT", maxLength: 64, nullable: true),
                ChainMatches = table.Column<bool>(type: "INTEGER", nullable: true),
                ServedByQertum = table.Column<bool>(type: "INTEGER", nullable: false),
                StateSinceUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                LastCheckedUtc = table.Column<DateTime>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_ProbeTargets", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentObservations_CertificateRequestId_Source_Address",
            table: "DeploymentObservations",
            columns: new[] { "CertificateRequestId", "Source", "Address" },
            unique: true,
            filter: "\"Address\" IS NOT NULL AND \"Source\" NOT IN ('AcmeValidation', 'Probe')");

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentObservations_Probe",
            table: "DeploymentObservations",
            columns: new[] { "CertificateRequestId", "Address", "Identifier" },
            unique: true,
            filter: "\"Source\" = 'Probe'");

        migrationBuilder.CreateIndex(
            name: "IX_CertificateNames_Name",
            table: "CertificateNames",
            column: "Name");

        migrationBuilder.CreateIndex(
            name: "IX_ProbeStateChanges_ProbeTargetId_AtUtc",
            table: "ProbeStateChanges",
            columns: new[] { "ProbeTargetId", "AtUtc" });

        migrationBuilder.CreateIndex(
            name: "IX_ProbeTargets_CertificateRequestId_Name_Address_Port",
            table: "ProbeTargets",
            columns: new[] { "CertificateRequestId", "Name", "Address", "Port" },
            unique: true,
            filter: "\"Address\" IS NOT NULL");

        migrationBuilder.CreateIndex(
            name: "IX_ProbeTargets_LastCheckedUtc",
            table: "ProbeTargets",
            column: "LastCheckedUtc");

        migrationBuilder.CreateIndex(
            name: "IX_ProbeTargets_NoAddress",
            table: "ProbeTargets",
            columns: new[] { "CertificateRequestId", "Name", "Port" },
            unique: true,
            filter: "\"Address\" IS NULL");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "CertificateNames");

        migrationBuilder.DropTable(
            name: "ProbeStateChanges");

        migrationBuilder.DropTable(
            name: "ProbeTargets");

        migrationBuilder.DropIndex(
            name: "IX_DeploymentObservations_CertificateRequestId_Source_Address",
            table: "DeploymentObservations");

        migrationBuilder.DropIndex(
            name: "IX_DeploymentObservations_Probe",
            table: "DeploymentObservations");

        migrationBuilder.DropColumn(
            name: "ProbeAllowedNamesJson",
            table: "Settings");

        migrationBuilder.DropColumn(
            name: "ProbeAllowedNetworksJson",
            table: "Settings");

        migrationBuilder.DropColumn(
            name: "ProbeEnabled",
            table: "Settings");

        migrationBuilder.DropColumn(
            name: "ProbePortsJson",
            table: "Settings");

        migrationBuilder.DropColumn(
            name: "LeafSha256",
            table: "CertificateRequests");

        migrationBuilder.DropColumn(
            name: "PqcLeafSha256",
            table: "CertificateRequests");

        migrationBuilder.DropColumn(
            name: "ProbeExcluded",
            table: "CertificateRequests");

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
    }
}

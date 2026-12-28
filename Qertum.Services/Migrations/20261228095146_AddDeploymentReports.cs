using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Qertum.Services.Migrations;

/// <inheritdoc />
public partial class _20261228095146_AddDeploymentReports : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "DeploymentReports",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                ReporterSubject = table.Column<string>(type: "TEXT", maxLength: 200, nullable: false),
                Name = table.Column<string>(type: "TEXT", maxLength: 253, nullable: false),
                Address = table.Column<string>(type: "TEXT", maxLength: 45, nullable: false),
                Port = table.Column<int>(type: "INTEGER", nullable: false),
                Fingerprint = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                CertificateRequestId = table.Column<Guid>(type: "TEXT", nullable: true),
                State = table.Column<string>(type: "TEXT", maxLength: 20, nullable: false),
                CertificateNames = table.Column<string>(type: "TEXT", nullable: false),
                SinceUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                LastSeenUtc = table.Column<DateTime>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_DeploymentReports", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_CertificateRequests_LeafSha256",
            table: "CertificateRequests",
            column: "LeafSha256");

        migrationBuilder.CreateIndex(
            name: "IX_CertificateRequests_PqcLeafSha256",
            table: "CertificateRequests",
            column: "PqcLeafSha256");

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentReports_CertificateRequestId",
            table: "DeploymentReports",
            column: "CertificateRequestId");

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentReports_LastSeenUtc",
            table: "DeploymentReports",
            column: "LastSeenUtc");

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentReports_ReporterSubject_Name_Address_Port",
            table: "DeploymentReports",
            columns: new[] { "ReporterSubject", "Name", "Address", "Port" },
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "DeploymentReports");

        migrationBuilder.DropIndex(
            name: "IX_CertificateRequests_LeafSha256",
            table: "CertificateRequests");

        migrationBuilder.DropIndex(
            name: "IX_CertificateRequests_PqcLeafSha256",
            table: "CertificateRequests");
    }
}

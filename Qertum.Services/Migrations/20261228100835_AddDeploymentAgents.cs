using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Qertum.Services.Migrations;

/// <inheritdoc />
public partial class _20261228100835_AddDeploymentAgents : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "DeploymentAgents",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Subject = table.Column<string>(type: "TEXT", maxLength: 200, nullable: false),
                Name = table.Column<string>(type: "TEXT", maxLength: 200, nullable: false),
                IntervalMinutes = table.Column<int>(type: "INTEGER", nullable: false),
                FirstReportUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                LastReportUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                ExcessPermissions = table.Column<string>(type: "TEXT", maxLength: 1000, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_DeploymentAgents", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_DeploymentAgents_Subject",
            table: "DeploymentAgents",
            column: "Subject",
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "DeploymentAgents");
    }
}

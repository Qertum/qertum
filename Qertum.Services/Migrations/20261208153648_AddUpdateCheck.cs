using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Qertum.Services.Migrations;

/// <inheritdoc />
public partial class _20261208153648_AddUpdateCheck : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "CheckForUpdates",
            table: "Settings",
            type: "INTEGER",
            nullable: false,
            defaultValue: false);

        migrationBuilder.CreateTable(
            name: "UpdateCheckStatus",
            columns: table => new
            {
                Id = table.Column<int>(type: "INTEGER", nullable: false),
                LatestVersion = table.Column<string>(type: "TEXT", maxLength: 64, nullable: true),
                ReleaseUrl = table.Column<string>(type: "TEXT", maxLength: 500, nullable: true),
                LastAttemptUtc = table.Column<DateTime>(type: "TEXT", nullable: true),
                LastSuccessUtc = table.Column<DateTime>(type: "TEXT", nullable: true),
                LastError = table.Column<string>(type: "TEXT", maxLength: 200, nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_UpdateCheckStatus", x => x.Id);
                table.CheckConstraint("CK_UpdateCheckStatus_Id", "\"Id\" = 1");
            });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "UpdateCheckStatus");

        migrationBuilder.DropColumn(
            name: "CheckForUpdates",
            table: "Settings");
    }
}

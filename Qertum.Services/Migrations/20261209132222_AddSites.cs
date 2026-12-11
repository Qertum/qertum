using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Qertum.Services.Migrations;

/// <inheritdoc />
public partial class _20261209132222_AddSites : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "SiteRanges",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                SiteId = table.Column<Guid>(type: "TEXT", nullable: false),
                Network = table.Column<string>(type: "TEXT", maxLength: 43, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_SiteRanges", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Sites",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Name = table.Column<string>(type: "TEXT", maxLength: 100, nullable: false, collation: "NOCASE"),
                Latitude = table.Column<double>(type: "REAL", nullable: false),
                Longitude = table.Column<double>(type: "REAL", nullable: false),
                CreatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Sites", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_SiteRanges_Network",
            table: "SiteRanges",
            column: "Network",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_SiteRanges_SiteId",
            table: "SiteRanges",
            column: "SiteId");

        migrationBuilder.CreateIndex(
            name: "IX_Sites_Name",
            table: "Sites",
            column: "Name",
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "SiteRanges");

        migrationBuilder.DropTable(
            name: "Sites");
    }
}

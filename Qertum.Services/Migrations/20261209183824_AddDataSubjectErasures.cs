using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Qertum.Services.Migrations;

/// <inheritdoc />
public partial class _20261209183824_AddDataSubjectErasures : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "DataSubjectErasures",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                QueryJson = table.Column<string>(type: "TEXT", maxLength: 2048, nullable: true),
                Status = table.Column<string>(type: "TEXT", maxLength: 20, nullable: false),
                CreatedBy = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                CreatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                ExecutedBy = table.Column<string>(type: "TEXT", maxLength: 256, nullable: true),
                FinishedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: true),
                ErasedJson = table.Column<string>(type: "TEXT", maxLength: 2048, nullable: true),
                KeptCount = table.Column<int>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_DataSubjectErasures", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_DataSubjectErasures_Status_CreatedAtUtc",
            table: "DataSubjectErasures",
            columns: new[] { "Status", "CreatedAtUtc" });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "DataSubjectErasures");
    }
}

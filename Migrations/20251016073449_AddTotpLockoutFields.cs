using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MvcAuthApp.Migrations
{
    /// <inheritdoc />
    public partial class AddTotpLockoutFields : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "TotpFailedAttempts",
                table: "Users",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<DateTime>(
                name: "TotpLockoutEnd",
                table: "Users",
                type: "timestamp with time zone",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "TotpFailedAttempts",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "TotpLockoutEnd",
                table: "Users");
        }
    }
}

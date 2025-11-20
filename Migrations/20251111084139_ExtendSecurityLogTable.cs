using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MvcAuthApp.Migrations
{
    /// <inheritdoc />
    public partial class ExtendSecurityLogTable : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_PasswordHistories_Users_UserId1",
                table: "PasswordHistories");

            migrationBuilder.DropIndex(
                name: "IX_PasswordHistories_UserId1",
                table: "PasswordHistories");

            migrationBuilder.DropColumn(
                name: "UserId1",
                table: "PasswordHistories");

            migrationBuilder.AddColumn<string>(
                name: "LastKnownCountry",
                table: "Users",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LastKnownIp",
                table: "Users",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<DateTime>(
                name: "LastLoginAt",
                table: "Users",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AlterColumn<string>(
                name: "IpAddress",
                table: "SecurityLogs",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "character varying(50)",
                oldMaxLength: 50,
                oldNullable: true);

            migrationBuilder.AddColumn<string>(
                name: "City",
                table: "SecurityLogs",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Country",
                table: "SecurityLogs",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "DeviceInfo",
                table: "SecurityLogs",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LoginMethod",
                table: "SecurityLogs",
                type: "character varying(50)",
                maxLength: 50,
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "RiskScore",
                table: "SecurityLogs",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<string>(
                name: "RiskType",
                table: "SecurityLogs",
                type: "character varying(50)",
                maxLength: 50,
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "Success",
                table: "SecurityLogs",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "UserAgent",
                table: "SecurityLogs",
                type: "character varying(300)",
                maxLength: 300,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_SecurityLogs_CreatedAt",
                table: "SecurityLogs",
                column: "CreatedAt");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityLogs_EventType",
                table: "SecurityLogs",
                column: "EventType");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityLogs_IpAddress",
                table: "SecurityLogs",
                column: "IpAddress");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityLogs_Username",
                table: "SecurityLogs",
                column: "Username");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_SecurityLogs_CreatedAt",
                table: "SecurityLogs");

            migrationBuilder.DropIndex(
                name: "IX_SecurityLogs_EventType",
                table: "SecurityLogs");

            migrationBuilder.DropIndex(
                name: "IX_SecurityLogs_IpAddress",
                table: "SecurityLogs");

            migrationBuilder.DropIndex(
                name: "IX_SecurityLogs_Username",
                table: "SecurityLogs");

            migrationBuilder.DropColumn(
                name: "LastKnownCountry",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "LastKnownIp",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "LastLoginAt",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "City",
                table: "SecurityLogs");

            migrationBuilder.DropColumn(
                name: "Country",
                table: "SecurityLogs");

            migrationBuilder.DropColumn(
                name: "DeviceInfo",
                table: "SecurityLogs");

            migrationBuilder.DropColumn(
                name: "LoginMethod",
                table: "SecurityLogs");

            migrationBuilder.DropColumn(
                name: "RiskScore",
                table: "SecurityLogs");

            migrationBuilder.DropColumn(
                name: "RiskType",
                table: "SecurityLogs");

            migrationBuilder.DropColumn(
                name: "Success",
                table: "SecurityLogs");

            migrationBuilder.DropColumn(
                name: "UserAgent",
                table: "SecurityLogs");

            migrationBuilder.AlterColumn<string>(
                name: "IpAddress",
                table: "SecurityLogs",
                type: "character varying(50)",
                maxLength: 50,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "character varying(64)",
                oldMaxLength: 64,
                oldNullable: true);

            migrationBuilder.AddColumn<int>(
                name: "UserId1",
                table: "PasswordHistories",
                type: "integer",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_PasswordHistories_UserId1",
                table: "PasswordHistories",
                column: "UserId1");

            migrationBuilder.AddForeignKey(
                name: "FK_PasswordHistories_Users_UserId1",
                table: "PasswordHistories",
                column: "UserId1",
                principalTable: "Users",
                principalColumn: "Id");
        }
    }
}

using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MvcAuthApp.Migrations
{
    /// <inheritdoc />
    public partial class AddLastKnownDevice : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "LastKnownDevice",
                table: "Users",
                type: "character varying(300)",
                maxLength: 300,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "LastKnownDevice",
                table: "Users");
        }
    }
}

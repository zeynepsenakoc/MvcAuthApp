using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace MvcAuthApp.Migrations
{
    /// <inheritdoc />
    public partial class AddGeoFields : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<double>(
                name: "LastKnownLatitude",
                table: "Users",
                type: "double precision",
                nullable: true);

            migrationBuilder.AddColumn<double>(
                name: "LastKnownLongitude",
                table: "Users",
                type: "double precision",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "LastKnownLatitude",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "LastKnownLongitude",
                table: "Users");
        }
    }
}

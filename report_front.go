package main

import (
	"database/sql"
	"net/http"
	"strings"

	"github.com/labstack/echo/v5"
)

type webReportParticipant struct {
	Player          Player
	IsReporter      bool
	IsReported      bool
	PlayerBanActive bool
	UserBanActive   bool
	Disabled        bool
}

type webReportSummary struct {
	Report
	ReportedPlayerName string
}

type webReportMessage struct {
	ReportEvidenceMessage
	PlayerName string
}

type reportsContext struct {
	baseContext
	User       *User
	Reports    []webReportSummary
	Status     string
	ReportType string
}

type reportContext struct {
	baseContext
	User            *User
	Report          Report
	Evidence        []webReportMessage
	Participants    []webReportParticipant
	ReporterName    string
	ReportedName    string
	SkinBanActive   bool
	CapeBanActive   bool
	ActionAvailable bool
}

func reportPlayerName(names map[string]string, id string) string {
	if name, ok := names[id]; ok {
		return name
	}
	return id
}

func reportedProfileName(report *Report, names map[string]string) string {
	if report.CapturedName.Valid {
		return report.CapturedName.String
	}
	return reportPlayerName(names, report.ReportedPlayerUUID)
}

func (app *App) reportTargetBanned(banType BanType, target sql.NullString) (bool, error) {
	if !target.Valid {
		return false, nil
	}
	ban, err := app.ActiveBan(banType, target.String)
	return ban != nil, err
}

// GET /web/admin/reports
func FrontReports(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		status := strings.ToUpper(c.QueryParam("status"))
		if status == "" {
			status = string(ReportStatusOpen)
		} else if status == "ALL" {
			status = ""
		}
		reportType := strings.ToUpper(c.QueryParam("type"))
		if reportType == "ALL" {
			reportType = ""
		}
		reports, err := app.reportsWithFilters(status, reportType)
		if err != nil {
			return err
		}
		reportedIDs := make([]string, 0, len(reports))
		for i := range reports {
			if !reports[i].CapturedName.Valid {
				reportedIDs = append(reportedIDs, reports[i].ReportedPlayerUUID)
			}
		}
		reportedNames := make(map[string]string, len(reportedIDs))
		if len(reportedIDs) > 0 {
			var players []struct{ UUID, Name string }
			if err := app.DB.Model(&Player{}).Select("uuid", "name").Where("uuid IN ?", reportedIDs).Scan(&players).Error; err != nil {
				return err
			}
			for i := range players {
				reportedNames[players[i].UUID] = players[i].Name
			}
		}
		items := make([]webReportSummary, len(reports))
		for i := range reports {
			items[i] = webReportSummary{Report: reports[i], ReportedPlayerName: reportedProfileName(&reports[i], reportedNames)}
		}
		return c.Render(http.StatusOK, "reports", reportsContext{
			baseContext: app.NewBaseContext(c), User: c.Get(CONTEXT_KEY_USER).(*User), Reports: items,
			Status: status, ReportType: reportType,
		})
	}
}

// GET /web/admin/reports/:id
func FrontReport(app *App) func(c *echo.Context) error {
	return app.withReport(func(c *echo.Context, report *Report) error {
		evidence, err := reportEvidence(report)
		if err != nil {
			return err
		}
		players, err := app.reportParticipantPlayers(report, evidence)
		if err != nil {
			return err
		}
		participants := make([]webReportParticipant, len(players))
		playerNames := make(map[string]string, len(players))
		actionAvailable := false
		for i := range players {
			playerNames[players[i].UUID] = players[i].Name
			playerBan, err := app.ActiveBan(BanTypePlayer, players[i].UUID)
			if err != nil {
				return err
			}
			userBan, err := app.ActiveBan(BanTypeUser, players[i].UserUUID)
			if err != nil {
				return err
			}
			participants[i] = webReportParticipant{
				Player: players[i], IsReporter: players[i].UUID == report.ReporterPlayerUUID,
				IsReported:      players[i].UUID == report.ReportedPlayerUUID,
				PlayerBanActive: playerBan != nil, UserBanActive: userBan != nil,
				Disabled: players[i].User.IsAdmin || userBan != nil,
			}
			actionAvailable = actionAvailable || !participants[i].Disabled
		}
		messages := make([]webReportMessage, len(evidence))
		for i := range evidence {
			messages[i] = webReportMessage{ReportEvidenceMessage: evidence[i], PlayerName: reportPlayerName(playerNames, evidence[i].ProfileID)}
		}
		nameBanActive, err := app.reportTargetBanned(BanTypeName, report.CapturedName)
		if err != nil {
			return err
		}
		skinBanActive, err := app.reportTargetBanned(BanTypeSkin, report.CapturedSkinHash)
		if err != nil {
			return err
		}
		capeBanActive, err := app.reportTargetBanned(BanTypeCape, report.CapturedCapeHash)
		if err != nil {
			return err
		}
		switch report.Type {
		case ReportTypeUsername:
			if report.CapturedName.Valid {
				actionAvailable = !nameBanActive
			}
		case ReportTypeSkin:
			actionAvailable = actionAvailable || (report.CapturedSkinHash.Valid && !skinBanActive) || (report.CapturedCapeHash.Valid && !capeBanActive)
		}
		return c.Render(http.StatusOK, "report", reportContext{
			baseContext: app.NewBaseContext(c), User: c.Get(CONTEXT_KEY_USER).(*User), Report: *report,
			Evidence: messages, Participants: participants,
			ReporterName: reportPlayerName(playerNames, report.ReporterPlayerUUID), ReportedName: reportedProfileName(report, playerNames),
			SkinBanActive: skinBanActive, CapeBanActive: capeBanActive, ActionAvailable: actionAvailable,
		})
	})
}

func (app *App) frontReportAction(success Translatable, destination string, action func(*echo.Context, *Report) error) echo.HandlerFunc {
	handle := app.withReport(action)
	return func(c *echo.Context) error {
		returnURL := destination
		if returnURL == "" {
			returnURL = getReturnURL(app, c)
		}
		if err := handle(c); err != nil {
			return wrapWebError(returnURL, err)
		}
		app.setSuccessMessage(c, success)
		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

func FrontDismissReport(app *App) func(c *echo.Context) error {
	return app.frontReportAction(Tr("Report dismissed."), "", func(c *echo.Context, report *Report) error {
		return app.dismissReport(report, c.Get(CONTEXT_KEY_USER).(*User))
	})
}

func FrontActionReport(app *App) func(c *echo.Context) error {
	return app.frontReportAction(Tr("Report action applied."), "", func(c *echo.Context, report *Report) error {
		if err := c.Request().ParseForm(); err != nil {
			return NewBadRequestUserError(Tr("Invalid report action."))
		}
		request := APIReportBanRequest{
			Texture: c.FormValue("texture"),
		}
		for _, rawTarget := range c.Request().Form["banTarget"] {
			if rawTarget == "" {
				continue
			}
			scope, playerUUID, ok := strings.Cut(rawTarget, ":")
			if !ok {
				return NewBadRequestUserError(Tr("Invalid report ban target."))
			}
			request.Targets = append(request.Targets, APIReportBanTarget{
				Scope: BanType(scope), PlayerUUID: playerUUID,
			})
		}
		if report.Type == ReportTypeChat {
			var err error
			request.ReasonID, request.ReasonMessage, err = webBanReason(c)
			if err != nil {
				return err
			}
			request.ExpiresAt, err = webNewBanExpiration(c)
			if err != nil {
				return err
			}
		}
		_, err := app.actionReport(report, c.Get(CONTEXT_KEY_USER).(*User), request)
		return err
	})
}

func FrontDeleteReport(app *App) func(c *echo.Context) error {
	destination := app.FrontEndURL + "/web/admin/reports?status=ARCHIVED"
	return app.frontReportAction(Tr("Report deleted."), destination, func(_ *echo.Context, report *Report) error {
		return app.deleteReport(report)
	})
}

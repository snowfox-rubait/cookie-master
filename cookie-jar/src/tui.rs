use anyhow::Result;
use crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Margin},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{
        Block, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table,
        TableState, Wrap,
    },
    Frame, Terminal,
};
use std::io;

use crate::{cli, db};

// ── Palette ───────────────────────────────────────────────────────────────────

const C_BG:      Color = Color::Rgb(15,  15,  25);
const C_PANEL:   Color = Color::Rgb(22,  33,  62);
const C_ACCENT:  Color = Color::Rgb(233, 69,  96);
const C_DIM:     Color = Color::Rgb(80,  90,  120);
const C_TEXT:    Color = Color::Rgb(224, 224, 224);
const C_OK:      Color = Color::Rgb(68,  204, 68);
const C_WARN:    Color = Color::Rgb(255, 200, 60);
const C_HEADER:  Color = Color::Rgb(168, 216, 234);

// ── State machine ─────────────────────────────────────────────────────────────

#[derive(PartialEq)]
enum Screen {
    List,
    Detail,
    Rename,
    ConfirmDelete,
    PasswordPrompt,
    PreviewCookies,
    Help,
}

struct App {
    screen: Screen,
    profiles: Vec<db::CookieProfile>,
    table_state: TableState,

    // rename input
    rename_input: String,
    rename_cursor: usize,

    // password prompt
    password_input: String,
    password_cursor: usize,
    password_action: PasswordAction,

    // preview
    preview_text: String,
    preview_scroll: u16,

    // status bar
    status: String,
    status_ok: bool,
}

#[derive(Clone)]
enum PasswordAction {
    Preview(i64),
}

impl App {
    fn new() -> Result<Self> {
        let profiles = db::list_profiles()?;
        let mut table_state = TableState::default();
        if !profiles.is_empty() {
            table_state.select(Some(0));
        }
        Ok(Self {
            screen: Screen::List,
            profiles,
            table_state,
            rename_input: String::new(),
            rename_cursor: 0,
            password_input: String::new(),
            password_cursor: 0,
            password_action: PasswordAction::Preview(0),
            preview_text: String::new(),
            preview_scroll: 0,
            status: String::from("Ready  |  ? for help"),
            status_ok: true,
        })
    }

    fn reload(&mut self) {
        self.profiles = db::list_profiles().unwrap_or_default();
        let len = self.profiles.len();
        if let Some(sel) = self.table_state.selected() {
            if sel >= len && len > 0 {
                self.table_state.select(Some(len - 1));
            }
        }
        if len == 0 {
            self.table_state.select(None);
        }
    }

    fn selected_profile(&self) -> Option<&db::CookieProfile> {
        self.table_state.selected().and_then(|i| self.profiles.get(i))
    }

    fn set_status(&mut self, msg: &str, ok: bool) {
        self.status = msg.to_string();
        self.status_ok = ok;
    }

    fn selected_id(&self) -> Option<i64> {
        self.selected_profile().map(|p| p.id)
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

pub fn run() -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new()?;
    let result = run_loop(&mut terminal, &mut app);

    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    result
}

fn run_loop<B: ratatui::backend::Backend>(
    terminal: &mut Terminal<B>,
    app: &mut App,
) -> Result<()> {
    loop {
        terminal.draw(|f| draw(f, app))?;

        if let Event::Key(key) = event::read()? {
            // Global quit
            if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                return Ok(());
            }

            match app.screen {
                Screen::List        => handle_list(app, key.code)?,
                Screen::Detail      => handle_detail(app, key.code),
                Screen::Rename      => handle_rename_input(app, key.code),
                Screen::ConfirmDelete => handle_confirm_delete(app, key.code)?,
                Screen::PasswordPrompt => handle_password(app, key.code)?,
                Screen::PreviewCookies => handle_preview(app, key.code),
                Screen::Help        => { if matches!(key.code, KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?')) { app.screen = Screen::List; } }
            }

            if app.screen == Screen::List && matches!(key.code, KeyCode::Char('q')) {
                return Ok(());
            }
        }
    }
}

// ── Input handlers ────────────────────────────────────────────────────────────

fn handle_list(app: &mut App, key: KeyCode) -> Result<()> {
    let len = app.profiles.len();
    match key {
        KeyCode::Down | KeyCode::Char('j') => {
            if len > 0 {
                let i = app.table_state.selected().unwrap_or(0);
                app.table_state.select(Some((i + 1).min(len - 1)));
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            if len > 0 {
                let i = app.table_state.selected().unwrap_or(0);
                app.table_state.select(Some(i.saturating_sub(1)));
            }
        }
        KeyCode::Char('g') => { app.table_state.select(Some(0)); }
        KeyCode::Char('G') => { if len > 0 { app.table_state.select(Some(len - 1)); } }
        KeyCode::Enter => {
            if app.selected_id().is_some() {
                app.screen = Screen::Detail;
                app.set_status("Enter: preview  d: delete  r: rename  Esc: back", true);
            }
        }
        KeyCode::Char('d') => {
            if app.selected_id().is_some() {
                app.screen = Screen::ConfirmDelete;
            }
        }
        KeyCode::Char('r') => {
            if let Some(p) = app.selected_profile() {
                app.rename_input = p.profile.clone();
                app.rename_cursor = app.rename_input.len();
                app.screen = Screen::Rename;
            }
        }
        KeyCode::Char('p') | KeyCode::Char('u') => {
            if let Some(id) = app.selected_id() {
                app.password_input.clear();
                app.password_cursor = 0;
                app.password_action = PasswordAction::Preview(id);
                app.screen = Screen::PasswordPrompt;
                app.set_status("Enter master password to decrypt", true);
            }
        }
        KeyCode::Char('?') => { app.screen = Screen::Help; }
        _ => {}
    }
    Ok(())
}

fn handle_detail(app: &mut App, key: KeyCode) {
    match key {
        KeyCode::Esc | KeyCode::Char('q') => {
            app.screen = Screen::List;
            app.set_status("Ready  |  ? for help", true);
        }
        KeyCode::Char('d') => { app.screen = Screen::ConfirmDelete; }
        KeyCode::Char('r') => {
            if let Some(p) = app.selected_profile() {
                app.rename_input = p.profile.clone();
                app.rename_cursor = app.rename_input.len();
                app.screen = Screen::Rename;
            }
        }
        KeyCode::Enter | KeyCode::Char('p') => {
            if let Some(id) = app.selected_id() {
                app.password_input.clear();
                app.password_cursor = 0;
                app.password_action = PasswordAction::Preview(id);
                app.screen = Screen::PasswordPrompt;
            }
        }
        _ => {}
    }
}

fn handle_rename_input(app: &mut App, key: KeyCode) {
    match key {
        KeyCode::Esc => { app.screen = Screen::List; }
        KeyCode::Enter => {
            if let Some(id) = app.selected_id() {
                let new_name = app.rename_input.trim().to_string();
                if new_name.is_empty() {
                    app.set_status("Profile name cannot be empty.", false);
                    app.screen = Screen::List;
                    return;
                }
                match db::rename_profile(id, &new_name) {
                    Ok(_) => {
                        app.reload();
                        app.set_status(&format!("Renamed to '{}'", new_name), true);
                    }
                    Err(e) => app.set_status(&format!("Error: {}", e), false),
                }
                app.screen = Screen::List;
            }
        }
        KeyCode::Backspace => {
            if app.rename_cursor > 0 {
                app.rename_cursor -= 1;
                app.rename_input.remove(app.rename_cursor);
            }
        }
        KeyCode::Left  => { app.rename_cursor = app.rename_cursor.saturating_sub(1); }
        KeyCode::Right => { app.rename_cursor = (app.rename_cursor + 1).min(app.rename_input.len()); }
        KeyCode::Char(c) => {
            app.rename_input.insert(app.rename_cursor, c);
            app.rename_cursor += 1;
        }
        _ => {}
    }
}

fn handle_confirm_delete(app: &mut App, key: KeyCode) -> Result<()> {
    match key {
        KeyCode::Char('y') | KeyCode::Char('Y') => {
            if let Some(id) = app.selected_id() {
                match db::delete_profile(id) {
                    Ok(_) => {
                        app.reload();
                        app.set_status(&format!("Deleted profile ID {}", id), true);
                    }
                    Err(e) => app.set_status(&format!("Error: {}", e), false),
                }
            }
            app.screen = Screen::List;
        }
        _ => {
            app.screen = Screen::List;
            app.set_status("Delete cancelled.", true);
        }
    }
    Ok(())
}

fn handle_password(app: &mut App, key: KeyCode) -> Result<()> {
    match key {
        KeyCode::Esc => {
            app.screen = Screen::List;
            app.password_input.clear();
        }
        KeyCode::Enter => {
            let pass = age::secrecy::SecretString::from(app.password_input.clone());
            app.password_input.clear();
            let action = app.password_action.clone();
            match action {
                PasswordAction::Preview(id) => {
                    match cli::decrypt_profile_cookies(id, pass) {
                        Ok(bytes) => {
                            app.preview_text = String::from_utf8_lossy(&bytes).to_string();
                            app.preview_scroll = 0;
                            app.screen = Screen::PreviewCookies;
                            app.set_status("Decrypted (in-memory only)  ↑/↓ scroll  q: back", true);
                        }
                        Err(e) => {
                            app.set_status(&format!("Decrypt failed: {}", e), false);
                            app.screen = Screen::List;
                        }
                    }
                }
            }
        }
        KeyCode::Backspace => {
            if app.password_cursor > 0 {
                app.password_cursor -= 1;
                app.password_input.remove(app.password_cursor);
            }
        }
        KeyCode::Char(c) => {
            app.password_input.insert(app.password_cursor, c);
            app.password_cursor += 1;
        }
        _ => {}
    }
    Ok(())
}

fn handle_preview(app: &mut App, key: KeyCode) {
    match key {
        KeyCode::Esc | KeyCode::Char('q') => {
            app.preview_text.clear();
            app.screen = Screen::List;
            app.set_status("Ready  |  ? for help", true);
        }
        KeyCode::Down | KeyCode::Char('j') => { app.preview_scroll = app.preview_scroll.saturating_add(1); }
        KeyCode::Up   | KeyCode::Char('k') => { app.preview_scroll = app.preview_scroll.saturating_sub(1); }
        KeyCode::PageDown => { app.preview_scroll = app.preview_scroll.saturating_add(20); }
        KeyCode::PageUp   => { app.preview_scroll = app.preview_scroll.saturating_sub(20); }
        _ => {}
    }
}

// ── Drawing ───────────────────────────────────────────────────────────────────

fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();

    // Background
    f.render_widget(
        Block::default().style(Style::default().bg(C_BG)),
        area,
    );

    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),  // header
            Constraint::Min(0),     // main
            Constraint::Length(3),  // status
        ])
        .split(area);

    draw_header(f, layout[0]);
    draw_status(f, layout[2], app);

    match app.screen {
        Screen::List           => draw_list(f, layout[1], app),
        Screen::Detail         => draw_detail(f, layout[1], app),
        Screen::Rename         => { draw_list(f, layout[1], app); draw_rename_popup(f, area, app); }
        Screen::ConfirmDelete  => { draw_list(f, layout[1], app); draw_confirm_popup(f, area, app); }
        Screen::PasswordPrompt => { draw_list(f, layout[1], app); draw_password_popup(f, area, app); }
        Screen::PreviewCookies => draw_preview(f, layout[1], app),
        Screen::Help           => draw_help(f, layout[1]),
    }
}

fn draw_header(f: &mut Frame, area: ratatui::layout::Rect) {
    let title = Paragraph::new(Line::from(vec![
        Span::styled("🍪 ", Style::default()),
        Span::styled("COOKIE JAR", Style::default().fg(C_ACCENT).add_modifier(Modifier::BOLD)),
        Span::styled("  —  secure cookie manager", Style::default().fg(C_DIM)),
    ]))
    .block(Block::default().borders(Borders::BOTTOM).border_style(Style::default().fg(C_PANEL)))
    .alignment(Alignment::Center);
    f.render_widget(title, area);
}

fn draw_status(f: &mut Frame, area: ratatui::layout::Rect, app: &App) {
    let color = if app.status_ok { C_DIM } else { C_WARN };
    let para = Paragraph::new(app.status.as_str())
        .style(Style::default().fg(color))
        .block(Block::default().borders(Borders::TOP).border_style(Style::default().fg(C_PANEL)))
        .alignment(Alignment::Center);
    f.render_widget(para, area);
}

fn draw_list(f: &mut Frame, area: ratatui::layout::Rect, app: &mut App) {
    let header_cells = ["ID", "Site", "Profile", "Saved At"]
        .iter()
        .map(|h| Cell::from(*h).style(Style::default().fg(C_HEADER).add_modifier(Modifier::BOLD)));
    let header = Row::new(header_cells)
        .style(Style::default().bg(C_PANEL))
        .height(1);

    let rows = app.profiles.iter().map(|p| {
        Row::new(vec![
            Cell::from(p.id.to_string()).style(Style::default().fg(C_DIM)),
            Cell::from(p.site.clone()).style(Style::default().fg(C_TEXT)),
            Cell::from(p.display_profile()).style(Style::default().fg(C_ACCENT)),
            Cell::from(p.created_at.clone()).style(Style::default().fg(C_DIM)),
        ])
        .height(1)
    });

    let table = Table::new(
        rows,
        [
            Constraint::Length(5),
            Constraint::Min(25),
            Constraint::Min(18),
            Constraint::Length(20),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(C_PANEL))
            .title(Span::styled(
                " Profiles ",
                Style::default().fg(C_ACCENT).add_modifier(Modifier::BOLD),
            )),
    )
    .row_highlight_style(
        Style::default()
            .bg(Color::Rgb(35, 50, 80))
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");

    f.render_stateful_widget(table, area, &mut app.table_state);

    if app.profiles.is_empty() {
        let empty = Paragraph::new("No cookie profiles stored.\nRun `cookie-jar listen` and save from the browser extension.")
            .style(Style::default().fg(C_DIM))
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: true });
        let inner = area.inner(Margin { vertical: 4, horizontal: 8 });
        f.render_widget(empty, inner);
    }
}

fn draw_detail(f: &mut Frame, area: ratatui::layout::Rect, app: &App) {
    if let Some(p) = app.selected_profile() {
        let text = vec![
            Line::from(vec![
                Span::styled("  ID       ", Style::default().fg(C_DIM)),
                Span::styled(p.id.to_string(), Style::default().fg(C_TEXT).add_modifier(Modifier::BOLD)),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("  Site     ", Style::default().fg(C_DIM)),
                Span::styled(&p.site, Style::default().fg(C_HEADER)),
            ]),
            Line::from(vec![
                Span::styled("  Profile  ", Style::default().fg(C_DIM)),
                Span::styled(p.display_profile(), Style::default().fg(C_ACCENT)),
            ]),
            Line::from(vec![
                Span::styled("  Saved    ", Style::default().fg(C_DIM)),
                Span::styled(&p.created_at, Style::default().fg(C_TEXT)),
            ]),
            Line::from(vec![
                Span::styled("  Blob     ", Style::default().fg(C_DIM)),
                Span::styled(
                    format!("{} bytes (encrypted)", p.encrypted_cookies.len()),
                    Style::default().fg(C_DIM),
                ),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("  Enter/p  ", Style::default().fg(C_ACCENT)),
                Span::styled("decrypt & preview cookies", Style::default().fg(C_TEXT)),
            ]),
            Line::from(vec![
                Span::styled("  r        ", Style::default().fg(C_ACCENT)),
                Span::styled("rename profile", Style::default().fg(C_TEXT)),
            ]),
            Line::from(vec![
                Span::styled("  d        ", Style::default().fg(C_ACCENT)),
                Span::styled("delete", Style::default().fg(C_TEXT)),
            ]),
            Line::from(vec![
                Span::styled("  Esc      ", Style::default().fg(C_ACCENT)),
                Span::styled("back to list", Style::default().fg(C_TEXT)),
            ]),
        ];

        let para = Paragraph::new(text)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(C_PANEL))
                    .title(Span::styled(
                        format!(" Profile — {} / {} ", p.site, p.profile),
                        Style::default().fg(C_ACCENT).add_modifier(Modifier::BOLD),
                    )),
            )
            .wrap(Wrap { trim: false });
        f.render_widget(para, area);
    }
}

fn draw_preview(f: &mut Frame, area: ratatui::layout::Rect, app: &App) {
    let para = Paragraph::new(app.preview_text.as_str())
        .style(Style::default().fg(Color::Rgb(168, 216, 160)).bg(Color::Rgb(10, 20, 10)))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(C_OK))
                .title(Span::styled(
                    " 🔓 Decrypted Cookies (in-memory only) ",
                    Style::default().fg(C_OK).add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: false })
        .scroll((app.preview_scroll, 0));
    f.render_widget(para, area);
}

fn centered_rect(percent_x: u16, height: u16, r: ratatui::layout::Rect) -> ratatui::layout::Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Fill(1),
            Constraint::Length(height),
            Constraint::Fill(1),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

fn draw_rename_popup(f: &mut Frame, area: ratatui::layout::Rect, app: &App) {
    let popup = centered_rect(60, 6, area);
    f.render_widget(Clear, popup);

    let display = format!("{}_", app.rename_input);
    let para = Paragraph::new(display.as_str())
        .style(Style::default().fg(C_TEXT).bg(C_PANEL))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(C_ACCENT))
                .title(Span::styled(
                    " Rename Profile (Enter to confirm, Esc to cancel) ",
                    Style::default().fg(C_ACCENT),
                )),
        );
    f.render_widget(para, popup);
}

fn draw_confirm_popup(f: &mut Frame, area: ratatui::layout::Rect, app: &App) {
    let popup = centered_rect(50, 7, area);
    f.render_widget(Clear, popup);

    let site = app.selected_profile().map(|p| p.site.as_str()).unwrap_or("?");
    let profile = app.selected_profile().map(|p| p.profile.as_str()).unwrap_or("?");

    let text = Text::from(vec![
        Line::from(""),
        Line::from(Span::styled(
            format!("  Delete '{} / {}'?", site, profile),
            Style::default().fg(C_TEXT),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("  y", Style::default().fg(C_ACCENT).add_modifier(Modifier::BOLD)),
            Span::styled(" confirm    ", Style::default().fg(C_DIM)),
            Span::styled("any other key", Style::default().fg(C_DIM)),
            Span::styled(" cancel", Style::default().fg(C_DIM)),
        ]),
    ]);

    let para = Paragraph::new(text)
        .style(Style::default().bg(Color::Rgb(40, 10, 10)))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(C_ACCENT))
                .title(Span::styled(" ⚠ Confirm Delete ", Style::default().fg(C_ACCENT))),
        );
    f.render_widget(para, popup);
}

fn draw_password_popup(f: &mut Frame, area: ratatui::layout::Rect, app: &App) {
    let popup = centered_rect(60, 7, area);
    f.render_widget(Clear, popup);

    let masked = "•".repeat(app.password_input.len()) + "_";

    let text = Text::from(vec![
        Line::from(""),
        Line::from(Span::styled(
            format!("  {}", masked),
            Style::default().fg(C_TEXT),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "  Enter to confirm  |  Esc to cancel",
            Style::default().fg(C_DIM),
        )),
    ]);

    let para = Paragraph::new(text)
        .style(Style::default().bg(C_PANEL))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(C_ACCENT))
                .title(Span::styled(" 🔑 Master Password ", Style::default().fg(C_ACCENT))),
        );
    f.render_widget(para, popup);
}

fn draw_help(f: &mut Frame, area: ratatui::layout::Rect) {
    let items: Vec<(&str, &str)> = vec![
        ("j / ↓",      "move down"),
        ("k / ↑",      "move up"),
        ("g",          "jump to top"),
        ("G",          "jump to bottom"),
        ("Enter",      "open detail view"),
        ("p / u",      "prompt password → preview decrypted cookies"),
        ("r",          "rename profile"),
        ("d",          "delete profile"),
        ("?",          "toggle this help"),
        ("q / Ctrl-C", "quit"),
        ("",           ""),
        ("CLI usage:", ""),
        ("cookie-jar use <id>",                           "stream to stdout (interactive password)"),
        ("COOKIE_JAR_PASSWORD=x cookie-jar use <id>",    "non-interactive (for scripts)"),
        ("yt-dlp --cookies <(cookie-jar use <id>) ...",  "process substitution"),
        ("read -rs COOKIE_JAR_PASSWORD && export ...",   "safe way to set env password"),
    ];

    let list_items: Vec<ListItem> = items.iter().map(|(key, desc)| {
        if key.is_empty() {
            ListItem::new(Line::from(""))
        } else if desc.is_empty() {
            ListItem::new(Line::from(Span::styled(*key, Style::default().fg(C_HEADER).add_modifier(Modifier::BOLD))))
        } else {
            ListItem::new(Line::from(vec![
                Span::styled(format!("  {:<42}", key), Style::default().fg(C_ACCENT)),
                Span::styled(*desc, Style::default().fg(C_TEXT)),
            ]))
        }
    }).collect();

    let list = List::new(list_items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(C_PANEL))
                .title(Span::styled(
                    " Help  (any key to close) ",
                    Style::default().fg(C_ACCENT).add_modifier(Modifier::BOLD),
                )),
        );

    f.render_widget(list, area);
}

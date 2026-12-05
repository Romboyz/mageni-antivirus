"""
Tests unitaires pour l'interface graphique Mageni.

Utilise tkinter directement (sans pytest-qt) car Tkinter
est inclus dans Python standard.

Ces tests vérifient :
- Le chargement des vues sans erreur
- L'initialisation des widgets principaux
- La logique métier des vues (sans interaction utilisateur)
"""

import os
import sys
import tkinter as tk
import pytest

# Assure que la racine est dans le path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ============================================================================
# FIXTURES
# ============================================================================

@pytest.fixture(scope="module")
def tk_root():
    """
    Fenêtre Tkinter partagée pour tous les tests.
    
    Portée 'module' : créée une seule fois pour tous les tests.
    """
    root = tk.Tk()
    root.withdraw()  # Cache la fenêtre pendant les tests
    yield root
    try:
        root.destroy()
    except Exception:
        pass


@pytest.fixture
def theme_applied(tk_root):
    """Applique le thème avant chaque test."""
    from mageni_gui.theme import apply_theme
    apply_theme(tk_root)
    return tk_root


# ============================================================================
# TESTS : THÈME
# ============================================================================

class TestTheme:
    """Tests du thème."""
    
    def test_colors_defined(self):
        """Toutes les couleurs principales existent."""
        from mageni_gui.theme import Colors
        
        required = [
            'BG_PRIMARY', 'BG_SECONDARY', 'BG_TERTIARY',
            'ACCENT', 'SUCCESS', 'DANGER', 'WARNING',
            'TEXT', 'TEXT_SECONDARY', 'TEXT_MUTED',
            'GOLD', 'GOLD_LIGHT',
        ]
        for attr in required:
            assert hasattr(Colors, attr), f"Couleur manquante : {attr}"
    
    def test_fonts_defined(self):
        """Toutes les polices existent."""
        from mageni_gui.theme import Fonts
        
        required = [
            'TITLE_XL', 'TITLE_L', 'TITLE_M', 'TITLE_S',
            'BODY_L', 'BODY', 'BODY_S', 'SMALL',
            'VERSE', 'MONO', 'BUTTON',
        ]
        for attr in required:
            assert hasattr(Fonts, attr), f"Police manquante : {attr}"
    
    def test_apply_theme(self, tk_root):
        """apply_theme ne plante pas."""
        from mageni_gui.theme import apply_theme
        style = apply_theme(tk_root)
        assert style is not None


# ============================================================================
# TESTS : VERSETS
# ============================================================================

class TestVerses:
    """Tests des versets."""
    
    def test_verses_count(self):
        """Au moins 10 versets disponibles."""
        from mageni_gui.verses import VERSES
        assert len(VERSES) >= 10
    
    def test_verse_structure(self):
        """Chaque verset a les champs requis."""
        from mageni_gui.verses import VERSES
        for v in VERSES:
            assert "ref" in v
            assert "text" in v
            assert "theme" in v
            assert v["ref"]
            assert v["text"]
    
    def test_daily_verse_stable(self):
        """Le verset du jour est stable dans la journée."""
        from mageni_gui.verses import get_daily_verse
        v1 = get_daily_verse()
        v2 = get_daily_verse()
        assert v1 == v2
    
    def test_random_verse(self):
        """Un verset aléatoire est valide."""
        from mageni_gui.verses import get_random_verse
        v = get_random_verse()
        assert "ref" in v
        assert "text" in v


# ============================================================================
# TESTS : SIDEBAR
# ============================================================================

class TestSidebar:
    """Tests de la sidebar."""
    
    def test_sidebar_creation(self, theme_applied):
        """La sidebar se crée sans erreur."""
        from mageni_gui.widgets.sidebar import Sidebar
        
        nav_called = []
        sidebar = Sidebar(theme_applied, on_navigate=lambda k: nav_called.append(k))
        assert sidebar is not None
        assert len(sidebar.buttons) >= 6  # au moins 6 boutons de nav
    
    def test_sidebar_navigation(self, theme_applied):
        """La navigation appelle le callback."""
        from mageni_gui.widgets.sidebar import Sidebar
        
        called = []
        sidebar = Sidebar(theme_applied, on_navigate=lambda k: called.append(k))
        sidebar._navigate("scan")
        assert "scan" in called
    
    def test_sidebar_set_active(self, theme_applied):
        """set_active change l'état."""
        from mageni_gui.widgets.sidebar import Sidebar
        
        sidebar = Sidebar(theme_applied, on_navigate=lambda k: None)
        sidebar.set_active("scan")
        assert sidebar.current_page == "scan"


# ============================================================================
# TESTS : TOPBAR
# ============================================================================

class TestTopBar:
    """Tests de la topbar."""
    
    def test_topbar_creation(self, theme_applied):
        """La topbar se crée sans erreur."""
        from mageni_gui.widgets.topbar import TopBar
        topbar = TopBar(theme_applied, title="Test")
        assert topbar is not None
    
    def test_topbar_set_title(self, theme_applied):
        """set_title change le titre."""
        from mageni_gui.widgets.topbar import TopBar
        topbar = TopBar(theme_applied, title="Initial")
        topbar.set_title("Nouveau")
        assert topbar.title_label.cget("text") == "Nouveau"


# ============================================================================
# TESTS : STATUS BAR
# ============================================================================

class TestStatusBar:
    """Tests de la statusbar."""
    
    def test_statusbar_creation(self, theme_applied):
        """La statusbar se crée."""
        from mageni_gui.widgets.statusbar import StatusBar
        sb = StatusBar(theme_applied)
        assert sb is not None
    
    def test_set_status(self, theme_applied):
        """set_status change le message."""
        from mageni_gui.widgets.statusbar import StatusBar
        sb = StatusBar(theme_applied)
        sb.set_status("Test message", "success")
        assert "Test message" in sb.status_label.cget("text")


# ============================================================================
# TESTS : VUES
# ============================================================================

class TestViews:
    """Tests des vues."""
    
    def test_home_view(self, theme_applied):
        """La vue Accueil se charge."""
        from mageni_gui.views.home_view import HomeView
        view = HomeView(theme_applied, on_navigate=lambda k: None)
        assert view is not None
        assert hasattr(view, "refresh")
    
    def test_scan_view(self, theme_applied):
        """La vue Scan se charge."""
        from mageni_gui.views.scan_view import ScanView
        view = ScanView(theme_applied, on_status=lambda *a, **kw: None)
        assert view is not None
        assert view.is_scanning is False
        assert view._stop_requested is False
    
    def test_scan_view_has_cards(self, theme_applied):
        """La vue Scan a bien les 3 cartes."""
        from mageni_gui.views.scan_view import ScanView
        view = ScanView(theme_applied, on_status=lambda *a, **kw: None)
        # Vérifie que les méthodes de démarrage existent
        assert hasattr(view, "_start_quick_scan")
        assert hasattr(view, "_start_full_scan")
        assert hasattr(view, "_start_custom_scan")
    
    def test_scan_view_progress_hidden_at_start(self, theme_applied):
        """La zone de progression est cachée au démarrage."""
        from mageni_gui.views.scan_view import ScanView
        view = ScanView(theme_applied, on_status=lambda *a, **kw: None)
        # progress_section ne doit pas être visible
        assert not view.progress_section.winfo_ismapped()
    
    def test_quarantine_view(self, theme_applied, tmp_path):
        """La vue Quarantaine se charge."""
        from mageni_gui.views.quarantine_view import QuarantineView
        view = QuarantineView(theme_applied, on_status=lambda *a, **kw: None)
        assert view is not None
        assert view.tree is not None
    
    def test_history_view(self, theme_applied):
        """La vue Historique se charge."""
        from mageni_gui.views.history_view import HistoryView
        view = HistoryView(theme_applied, on_status=lambda *a, **kw: None)
        assert view is not None
        assert view.tree is not None
    
    def test_update_view(self, theme_applied):
        """La vue Mises à jour se charge."""
        from mageni_gui.views.update_view import UpdateView
        view = UpdateView(theme_applied, on_status=lambda *a, **kw: None)
        assert view is not None
    
    def test_settings_view(self, theme_applied):
        """La vue Paramètres se charge."""
        from mageni_gui.views.settings_view import SettingsView
        view = SettingsView(theme_applied, on_status=lambda *a, **kw: None)
        assert view is not None
    
    def test_help_view(self, theme_applied):
        """La vue Aide se charge."""
        from mageni_gui.views.help_view import HelpView
        view = HelpView(theme_applied, on_status=lambda *a, **kw: None)
        assert view is not None
        assert len(view.toc_buttons) >= 5


# ============================================================================
# TESTS : HELP VIEW
# ============================================================================

class TestHelpView:
    """Tests spécifiques de la vue Aide."""
    
    def test_sections_defined(self):
        """Les sections d'aide existent."""
        from mageni_gui.views.help_view import SECTIONS
        assert len(SECTIONS) >= 8
        for s in SECTIONS:
            assert "title" in s
            assert "content" in s
            assert s["title"]
            assert s["content"]
    
    def test_navigation_between_sections(self, theme_applied):
        """On peut naviguer entre les sections."""
        from mageni_gui.views.help_view import HelpView
        view = HelpView(theme_applied, on_status=lambda *a, **kw: None)
        view._show_section(0)
        assert view.current_section == 0
        view._show_section(2)
        assert view.current_section == 2


# ============================================================================
# TESTS : SCAN CACHE
# ============================================================================

class TestScanCache:
    """Tests du cache de scan."""
    
    def test_cache_creation(self, tmp_path):
        """Le cache se crée."""
        from mageni_core.utils.scan_cache import ScanCache
        cache = ScanCache(db_path=str(tmp_path / "test_cache.db"))
        assert cache is not None
    
    def test_cache_put_get(self, tmp_path):
        """On peut stocker et récupérer."""
        from mageni_core.utils.scan_cache import ScanCache
        
        cache = ScanCache(db_path=str(tmp_path / "test_cache.db"))
        
        # Crée un fichier test
        test_file = tmp_path / "test.txt"
        test_file.write_text("contenu test")
        
        # Put
        cache.put(str(test_file), "CLEAN", 0, [])
        
        # Get
        result = cache.get(str(test_file))
        assert result is not None
        assert result["verdict"] == "CLEAN"
        assert result["score"] == 0
    
    def test_cache_miss_modified_file(self, tmp_path):
        """Modifier un fichier invalide le cache."""
        import time
        from mageni_core.utils.scan_cache import ScanCache
        
        cache = ScanCache(db_path=str(tmp_path / "test_cache.db"))
        
        test_file = tmp_path / "test.txt"
        test_file.write_text("original")
        cache.put(str(test_file), "CLEAN", 0, [])
        
        # Modifie le fichier
        time.sleep(0.1)  # Assure que mtime change
        test_file.write_text("modifié")
        
        # Le cache doit manquer
        result = cache.get(str(test_file))
        assert result is None
    
    def test_cache_invalidate(self, tmp_path):
        """On peut invalider une entrée."""
        from mageni_core.utils.scan_cache import ScanCache
        
        cache = ScanCache(db_path=str(tmp_path / "test_cache.db"))
        test_file = tmp_path / "test.txt"
        test_file.write_text("test")
        cache.put(str(test_file), "CLEAN", 0, [])
        
        assert cache.invalidate(str(test_file))
        assert cache.get(str(test_file)) is None
    
    def test_cache_clear(self, tmp_path):
        """On peut vider le cache."""
        from mageni_core.utils.scan_cache import ScanCache
        
        cache = ScanCache(db_path=str(tmp_path / "test_cache.db"))
        test_file = tmp_path / "test.txt"
        test_file.write_text("test")
        cache.put(str(test_file), "CLEAN", 0, [])
        
        count = cache.clear()
        assert count >= 1
        assert cache.get(str(test_file)) is None
    
    def test_cache_statistics(self, tmp_path):
        """Les stats du cache sont cohérentes."""
        from mageni_core.utils.scan_cache import ScanCache
        
        cache = ScanCache(db_path=str(tmp_path / "test_cache.db"))
        
        # Crée DEUX fichiers pour avoir un vrai miss (fichier existant mais pas en cache)
        test_file = tmp_path / "test.txt"
        test_file.write_text("test")
        
        other_file = tmp_path / "other.txt"
        other_file.write_text("other content")
        
        cache.put(str(test_file), "CLEAN", 0, [])
        
        cache.get(str(test_file))    # Hit
        cache.get(str(other_file))   # Miss (fichier existe mais pas en cache)
        
        stats = cache.get_statistics()
        assert stats["hits"] == 1
        assert stats["misses"] >= 1
        assert stats["total_entries"] >= 1


# ============================================================================
# TESTS : SIDEBAR — BOUTON AIDE
# ============================================================================

class TestSidebarHelp:
    """Vérifie que le bouton Aide est présent."""
    
    def test_help_in_sidebar(self, theme_applied):
        """La sidebar contient un bouton Aide."""
        from mageni_gui.widgets.sidebar import Sidebar
        sidebar = Sidebar(theme_applied, on_navigate=lambda k: None)
        assert "help" in sidebar.buttons
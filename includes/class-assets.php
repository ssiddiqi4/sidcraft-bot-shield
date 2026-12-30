<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Prints the small scripts and styles of the pages this plugin draws itself (login second step, browser check) through the WordPress script and style API. */
class Botvanguard_Assets {

	/** Print an inline script now, on a page that is not a normal WordPress page. */
	public static function print_script( $handle, $js ) {
		wp_register_script( $handle, false, array(), BOTVANGUARD_VERSION, true );
		wp_add_inline_script( $handle, $js );
		wp_print_scripts( $handle );
	}

	/** Print inline CSS now (inside <head> of a page this plugin draws itself). */
	public static function print_style( $handle, $css ) {
		wp_register_style( $handle, false, array(), BOTVANGUARD_VERSION );
		wp_add_inline_style( $handle, $css );
		wp_print_styles( $handle );
	}
}

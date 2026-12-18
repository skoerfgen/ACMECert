<?php

namespace skoerfgen\ACMECert;

function openssl_error_string(){
	if (!array_key_exists('offline_openssl_error_queue',$GLOBALS)){
		return \openssl_error_string();
	}

	$GLOBALS['offline_openssl_error_calls']++;
	if (!$GLOBALS['offline_openssl_error_queue']) return false;
	return array_shift($GLOBALS['offline_openssl_error_queue']);
}

function openssl_pkey_get_details($key){
	if (!empty($GLOBALS['offline_force_key_details_failure'])) return false;
	return \openssl_pkey_get_details($key);
}
#!/usr/bin/env python3
"""Score photos from a local folder or the macOS Photos App via Vision.

macOS-only: requires the PyObjC frameworks (Foundation, Vision, Photos),
which are not available on the Linux CI runner.
"""

import argparse
import os
import sys
from collections.abc import Callable
from typing import Any

from Foundation import NSURL
import Photos
import Vision

ScoreResult = dict[str, Any]
CompletionHandler = Callable[[Any, Any], None]
DataHandler = Callable[[Any, Any, Any, Any], None]


def process_vision_request(handler: Any, score_container: ScoreResult) -> None:
    """Executes the aesthetic scoring request on the provided handler."""

    def completion_handler(request: Any, error: Any) -> None:
        if error:
            score_container["error"] = error.localizedDescription()
            return

        results = request.results()
        if results and len(results) > 0:
            observation = results[0]  # First object in array
            score_container["score"] = observation.overallScore()
            score_container["is_utility"] = observation.isUtility()

    request = Vision.VNCalculateImageAestheticsScoresRequest.alloc().initWithCompletionHandler_(
        completion_handler
    )
    success, error = handler.performRequests_error_([request], None)
    if not success and error:
        score_container["error"] = error.localizedDescription()


def get_local_aesthetic_score(file_path: str) -> ScoreResult:
    """Processes an image from a local file path."""
    score_container: ScoreResult = {
        "filename": file_path,
        "score": 0.0,
        "is_utility": False,
        "error": None,
    }
    if not os.path.exists(file_path):
        score_container["error"] = "File not found."
        return score_container

    file_url = NSURL.fileURLWithPath_(os.path.abspath(file_path))
    handler = Vision.VNImageRequestHandler.alloc().initWithURL_options_(file_url, None)
    process_vision_request(handler, score_container)
    return score_container


def get_photos_app_aesthetic_score(asset: Any, target_name: str) -> ScoreResult:
    """Downloads (if iCloud optimized) and scores an asset from the macOS Photos App."""
    score_container: ScoreResult = {
        "filename": target_name,
        "score": 0.0,
        "is_utility": False,
        "error": None,
    }

    options = Photos.PHImageRequestOptions.new()
    options.setSynchronous_(True)
    options.setNetworkAccessAllowed_(True)  # Pull from iCloud if optimized

    # Nested handler to receive byte streams safely
    def data_handler(data: Any, _dataUTI: Any, _orientation: Any, _info: Any) -> None:
        if not data:
            score_container["error"] = "Could not pull system image buffer."
            return
        handler = Vision.VNImageRequestHandler.alloc().initWithData_options_(data, None)
        process_vision_request(handler, score_container)

    Photos.PHImageManager.defaultManager().requestImageDataAndOrientationForAsset_options_resultHandler_(
        asset, options, data_handler
    )
    return score_container


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Score photos from either local directory or macOS Photos database."
    )
    parser.add_argument("filenames", nargs="+", help="Space-separated target filenames")
    parser.add_argument(
        "--library",
        choices=["local", "photosapp"],
        default="local",
        help="Choose target execution: 'local' (default) or 'photosapp'",
    )
    args = parser.parse_args()

    print(f"Mode: Checking images via [{args.library.upper()}] engine...")
    print(f"Analyzing {len(args.filenames)} targets...\n")

    results_list: list[ScoreResult] = []

    if args.library == "photosapp":
        # Check permissions manually for the Photos App subsystem
        status = Photos.PHPhotoLibrary.authorizationStatusForAccessLevel_(
            Photos.PHAccessLevelReadWrite
        )
        if status != Photos.PHAuthorizationStatusAuthorized:
            sys.exit(
                "Access Denied. Ensure Terminal/iTerm2 has permissions toggled ON under "
                "System Settings > Privacy & Security > Photos."
            )

        print("Scanning internal Apple Photos repository. Please wait...")
        fetch_options = Photos.PHFetchOptions.new()
        all_assets = Photos.PHAsset.fetchAssetsWithOptions_(fetch_options)

        matched_assets: dict[str, Any] = {}
        # Scan through library assets to pair with your argument criteria
        for i in range(all_assets.count()):
            asset = all_assets.objectAtIndex_(i)
            resources = Photos.PHAssetResource.assetResourcesForAsset_(asset)
            if resources and len(resources) > 0:
                orig_name = str(resources[0].originalFilename())
                if orig_name in args.filenames:
                    matched_assets[orig_name] = asset

        for filename in args.filenames:
            if filename in matched_assets:
                result = get_photos_app_aesthetic_score(matched_assets[filename], filename)
            else:
                result = {
                    "filename": filename,
                    "score": 0.0,
                    "is_utility": False,
                    "error": "Not found in Photos App Library.",
                }
            results_list.append(result)

    else:  # Local folder option
        for filename in args.filenames:
            result = get_local_aesthetic_score(filename)
            results_list.append(result)

    # Sort results safely (errors at the bottom, scores in descending order)
    results_list.sort(key=lambda x: (x["error"] is not None, -x["score"]))

    # Render Table Output
    print(f"{'Filename':<25} | {'Aesthetic Score':<15} | {'Is Utility?'}")
    print("-" * 60)
    for item in results_list:
        if item["error"]:
            print(f"{item['filename']:<25} | Error: {item['error']}")
        else:
            score_str = f"{item['score']:.4f}"
            print(
                f"{item['filename']:<25} | {score_str:<15} | "
                f"{'Yes' if item['is_utility'] else 'No'}"
            )

    # Print out Top Pick Winner
    valid_picks = [r for r in results_list if r["error"] is None]
    if valid_picks:
        winner = valid_picks[0]
        print("-" * 60)
        print(f"🏆 BEST PHOTO: {winner['filename']} (Score: {winner['score']:.4f})")


if __name__ == "__main__":
    main()

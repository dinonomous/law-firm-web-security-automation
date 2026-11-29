from importlib.resources import files


def test_data_dir_ships_with_the_package() -> None:
    # uv_build packages every file under src/sentinel; checks read data via importlib.resources.
    assert files("sentinel").joinpath("data").is_dir()

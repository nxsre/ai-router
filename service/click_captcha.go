package service

import (
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"math/rand/v2"
	"sync"

	"github.com/golang/freetype/truetype"
	captcha "github.com/wenlng/go-captcha/v2"
	"github.com/wenlng/go-captcha/v2/base/option"
	"github.com/wenlng/go-captcha/v2/click"
	"golang.org/x/image/font/gofont/goregular"
)

const loginClickCaptchaVerifyPadding = 10

// LoginCaptchaClickPoint 用户在主图上的点击坐标（与生成图像像素坐标一致）
type LoginCaptchaClickPoint struct {
	X int `json:"x"`
	Y int `json:"y"`
}

type loginCaptchaStoredDot struct {
	X      int `json:"x"`
	Y      int `json:"y"`
	Width  int `json:"width"`
	Height int `json:"height"`
}

var (
	clickCaptchaMu       sync.Mutex
	clickCaptchaInstance click.Captcha
	clickCaptchaInitErr  error
)

func loginCaptchaCharPool() []string {
	const charset = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	out := make([]string, 0, len(charset))
	for _, r := range charset {
		out = append(out, string(r))
	}
	return out
}

func loginCaptchaBackground(width, height int) image.Image {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			base := uint8(rand.IntN(50) + 160)
			img.SetRGBA(x, y, color.RGBA{
				R: base - uint8(rand.IntN(25)),
				G: base - uint8(rand.IntN(20)),
				B: base + uint8(rand.IntN(20)),
				A: 255,
			})
		}
	}
	return img
}

func initLoginClickCaptcha() (click.Captcha, error) {
	fontFace, err := truetype.Parse(goregular.TTF)
	if err != nil {
		return nil, fmt.Errorf("parse bundled font: %w", err)
	}

	builder := captcha.NewClickBuilder(
		click.WithRangeLen(option.RangeVal{Min: 5, Max: 6}),
		click.WithRangeVerifyLen(option.RangeVal{Min: 3, Max: 4}),
	)
	bg := loginCaptchaBackground(300, 220)
	builder.SetResources(
		click.WithChars(loginCaptchaCharPool()),
		click.WithFonts([]*truetype.Font{fontFace}),
		click.WithBackgrounds([]image.Image{bg}),
	)
	return builder.Make(), nil
}

func getLoginClickCaptcha() (click.Captcha, error) {
	clickCaptchaMu.Lock()
	defer clickCaptchaMu.Unlock()
	if clickCaptchaInitErr != nil {
		return nil, clickCaptchaInitErr
	}
	if clickCaptchaInstance != nil {
		return clickCaptchaInstance, nil
	}
	capt, err := initLoginClickCaptcha()
	if err != nil {
		clickCaptchaInitErr = err
		return nil, err
	}
	clickCaptchaInstance = capt
	return capt, nil
}

// GenerateLoginClickCaptcha 生成点击验证码；dotsJSON 写入会话供校验；dotNum 为需点击次数。
func GenerateLoginClickCaptcha() (masterImageBase64 string, thumbImageBase64 string, dotsJSON []byte, dotNum int, err error) {
	capt, err := getLoginClickCaptcha()
	if err != nil {
		return "", "", nil, 0, err
	}
	data, err := capt.Generate()
	if err != nil {
		return "", "", nil, 0, err
	}
	masterB64, err := data.GetMasterImage().ToBase64Data()
	if err != nil {
		return "", "", nil, 0, err
	}
	thumbB64, err := data.GetThumbImage().ToBase64Data()
	if err != nil {
		return "", "", nil, 0, err
	}

	dotsMap := data.GetData()
	if len(dotsMap) == 0 {
		return "", "", nil, 0, fmt.Errorf("empty captcha dots")
	}
	ordered := make([]loginCaptchaStoredDot, len(dotsMap))
	for i := 0; i < len(dotsMap); i++ {
		d := dotsMap[i]
		if d == nil {
			return "", "", nil, 0, fmt.Errorf("missing dot index %d", i)
		}
		ordered[i] = loginCaptchaStoredDot{X: d.X, Y: d.Y, Width: d.Width, Height: d.Height}
	}
	raw, err := json.Marshal(ordered)
	if err != nil {
		return "", "", nil, 0, err
	}
	return masterB64, thumbB64, raw, len(ordered), nil
}

// ValidateLoginClickCaptcha 校验用户点击序列是否与会话中保存的点区域匹配（顺序一致）。
func ValidateLoginClickCaptcha(storedJSON []byte, points []LoginCaptchaClickPoint) bool {
	var expected []loginCaptchaStoredDot
	if err := json.Unmarshal(storedJSON, &expected); err != nil {
		return false
	}
	if len(points) != len(expected) {
		return false
	}
	for i := range expected {
		pt := points[i]
		e := expected[i]
		if !click.Validate(pt.X, pt.Y, e.X, e.Y, e.Width, e.Height, loginClickCaptchaVerifyPadding) {
			return false
		}
	}
	return true
}
